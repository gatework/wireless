package cli

import (
	"fmt"
	"io"
	"os"
	"strings"

	"github.com/spf13/cobra"

	ncli "github.com/gatework/netops/v2/cli"
	"github.com/gatework/netops/v2/evidence"

	"github.com/gatework/wireless/action"
)

type changeOptions struct {
	plan, all, save               bool
	action, file, journal, ticket string
	show, apply, verify, confirm  string
}

func (a *app) changeCommand() *cobra.Command {
	var o changeOptions
	cmd := &cobra.Command{
		Use: "change [MAC|IP|账号]...", Short: "规划、审阅、执行及复核终端变更",
		Long: "--plan --action kick " + shortKick + "。\n--plan --action block " + shortBlockAdd + "。\n--plan --action unblock " + shortBlockDel + "。",
		Example: "  wireless change --plan --action kick 192.0.2.10\n" +
			"  wireless change --plan --action block --file stations.txt --save\n" +
			"  wireless change --show PLAN_ID\n  wireless change --apply PLAN_ID --confirm PLAN_ID\n" +
			"  wireless change --verify EXECUTION_ID",
		Args: o.validate,
		RunE: func(cmd *cobra.Command, args []string) error {
			ctx := cmd.Context()
			switch {
			case o.plan:
				return a.planAction(ctx, o.journal, action.Kind(o.action), args, o.all, o.file, o.save, o.ticket)
			case o.show != "":
				return a.showStationChange(ctx, o.journal, o.show)
			case o.apply != "":
				return a.applyStationChange(ctx, o.journal, o.apply)
			default:
				return a.verifyStationChange(ctx, o.journal, o.verify)
			}
		},
	}
	f := cmd.Flags()
	f.BoolVar(&o.plan, "plan", false, "解析终端目标并保存计划")
	f.StringVar(&o.show, "show", "", "审阅计划或执行记录 `REF`")
	f.StringVar(&o.apply, "apply", "", "执行已审阅的 `PLAN_ID`")
	f.StringVar(&o.verify, "verify", "", "只读复核指定的 `EXECUTION_ID`")
	f.StringVar(&o.confirm, "confirm", "", "执行时确认所审计划的完整摘要")
	f.StringVar(&o.ticket, "ticket", "", "变更工单编号，随计划一同审阅")
	f.StringVar(&o.action, "action", "", "计划中的终端操作（kick、block、unblock）")
	f.BoolVar(&o.all, "all", false, flagAll)
	f.StringVar(&o.file, "file", "", flagFile)
	f.BoolVar(&o.save, "save", false, flagSave)
	f.StringVar(&o.journal, "journal", "", "旧版目录选项，执行记录由环境统一管理")
	cmd.MarkFlagsMutuallyExclusive("plan", "show", "apply", "verify")
	ncli.DescribeChangeActions(cmd, []string{"action"}, []string{"confirm"})
	ncli.SetChoices(f.Lookup("action"), "kick", "block", "unblock")
	ncli.SetFlagContract(f.Lookup("ticket"), ncli.FlagContract{Requires: []string{"plan"}})
	return cmd
}

// validate runs before settings, target files, the journal or devices are opened.
func (o *changeOptions) validate(cmd *cobra.Command, args []string) error {
	if err := cmd.ValidateFlagGroups(); err != nil {
		return err
	}
	if !o.plan && o.show == "" && o.apply == "" && o.verify == "" {
		return fmt.Errorf("%w: 请选择 --plan、--show REF、--apply PLAN_ID 或 --verify EXECUTION_ID", ncli.ErrUsage)
	}
	if err := o.validateScope(cmd); err != nil {
		return err
	}
	if o.plan {
		return o.validatePlan(cmd, args)
	}
	if len(args) != 0 {
		return fmt.Errorf("%w: 只有 --plan 接受终端位置参数", ncli.ErrUsage)
	}
	switch {
	case o.show != "":
		if !evidence.Digest(o.show).Valid() && !validAttemptID(o.show) {
			return fmt.Errorf("%w: --show 需要完整计划摘要或执行 ID", ncli.ErrUsage)
		}
	case o.apply != "":
		if !evidence.Digest(o.apply).Valid() {
			return fmt.Errorf("%w: --apply 和 --confirm 需要完整计划摘要", ncli.ErrUsage)
		}
		return ncli.ConfirmDigest(evidence.Digest(o.apply), o.confirm)
	case !validAttemptID(o.verify):
		return fmt.Errorf("%w: --verify 需要 32 位小写十六进制执行 ID", ncli.ErrUsage)
	}
	return nil
}

func (o *changeOptions) validateScope(cmd *cobra.Command) error {
	for _, group := range []struct {
		allowed bool
		names   string
	}{
		{o.plan, "action all file save ticket select exclude snapshot live cache-dir"},
		{o.apply != "", "confirm"},
		{o.plan || o.show != "", "offline"},
		{o.show == "", "env-file"},
	} {
		if group.allowed {
			continue
		}
		for flag := range strings.FieldsSeq(group.names) {
			if cmd.Flags().Changed(flag) {
				return fmt.Errorf("%w: --%s 不适用于所选变更操作", ncli.ErrUsage, flag)
			}
		}
	}
	for _, name := range []string{"file", "journal"} {
		if f := cmd.Flags().Lookup(name); f.Changed {
			path := f.Value.String()
			if strings.TrimSpace(path) == "" || strings.HasPrefix(path, "-") {
				return fmt.Errorf("%w: --%s 需要路径，以 - 开头的文件名请使用 ./ 前缀", ncli.ErrUsage, name)
			}
		}
	}
	return nil
}

func (o *changeOptions) validatePlan(cmd *cobra.Command, args []string) error {
	if cmd.Flags().Changed("ticket") && (strings.TrimSpace(o.ticket) != o.ticket || o.ticket == "" || len(o.ticket) > 128 || strings.ContainsAny(o.ticket, "\x00\r\n")) {
		return ncli.WithIssue(ncli.ErrUsage, "ticket", "invalid_value")
	}
	if !action.Kind(o.action).Valid() {
		return fmt.Errorf("%w: --plan 需要 --action kick、block 或 unblock", ncli.ErrUsage)
	}
	if o.action == string(action.KindKick) && cmd.Flags().Changed("save") {
		return ncli.WithIssue(fmt.Errorf("%w: --save 只适用于 block 或 unblock", ncli.ErrUsage), "save", "not_applicable")
	}
	if len(args) == 0 && o.file == "" {
		return fmt.Errorf("%w: 请指定终端目标或 --file", ncli.ErrUsage)
	}
	if len(args) > maxTargets {
		return fmt.Errorf("%w: 最多接受 %d 个终端目标", ncli.ErrUsage, maxTargets)
	}
	for _, target := range args {
		if strings.TrimSpace(target) == "" {
			return fmt.Errorf("%w: 终端目标不能为空", ncli.ErrUsage)
		}
	}
	if cmd.Flags().Changed("snapshot") {
		if live, _ := cmd.Flags().GetBool("live"); live {
			return fmt.Errorf("%w: --live 与 --snapshot 冲突", ncli.ErrUsage)
		}
		return ncli.ValidateSnapshotID(cmd.Flag("snapshot").Value.String())
	}
	return nil
}

// NetOps journal attempts use the canonical lowercase hex of a 16-byte ID.
func validAttemptID(s string) bool {
	return len(s) == 32 && strings.Trim(s, "0123456789abcdef") == ""
}

// readTargets refuses oversized files before interpreting any prefix as
// a complete station or list. Exactly one MiB is valid.
func readTargets(path string) ([]string, error) {
	const maxBytes = 1 << 20
	f, err := os.Open(path)
	if err != nil {
		return nil, fmt.Errorf("cli: %w", err)
	}
	defer f.Close()
	body, err := io.ReadAll(io.LimitReader(f, maxBytes+1))
	if err != nil {
		return nil, fmt.Errorf("cli: %w", err)
	}
	if len(body) > maxBytes {
		return nil, fmt.Errorf("%w: %s", ncli.ErrUsage, msgStationFileTooLarge)
	}
	var out []string
	for raw := range strings.SplitSeq(string(body), "\n") {
		line, _, _ := strings.Cut(raw, "#")
		if line = strings.TrimSpace(line); line != "" {
			out = append(out, line)
			if len(out) > maxTargets {
				return nil, fmt.Errorf("%w: "+msgStationTooMany, ncli.ErrUsage, maxTargets)
			}
		}
	}
	return out, nil
}
