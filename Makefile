# Shared gates come from the published go-standards; see standard.mk.
include standard.mk

CHECK_EXTRA := modverify scripted cli-contract

.PHONY: modverify scripted cli-contract build corpus fuzz
modverify:
	$(GO) mod verify

scripted:
	$(GO) test -race -count=1 -tags scripted -run '^TestLive' ./internal/bootstrap ./internal/cli

cli-contract:
	@set -eu; tmp=$$(mktemp -d); trap 'rm -rf "$$tmp"' EXIT; \
	  $(GO) build -o "$$tmp/wireless" ./cmd/wireless; \
	  sdk=$$($(GO) list -m -f '{{.Dir}}' github.com/gatework/netops); \
	  python3 "$$sdk/scripts/check-cli-contract.py" "$$tmp/wireless"

build:
	$(GO) build -o bin/wireless ./cmd/wireless

# Private corpus: real snapshots kept outside the repository.
corpus:
	WIRELESS_CORPUS="$(WIRELESS_CORPUS)" $(GO) test -count=1 -run '^TestPrivateCorpus$$' -v ./vendors/h3c

fuzz:
	$(GO) test -run '^$$' -fuzz FuzzDecode -fuzztime 60s ./vendors/h3c
