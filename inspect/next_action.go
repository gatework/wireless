package inspect

// NextAction is a read-only follow-up in an inspection operation's next_actions.
// Operation is the complete catalog ID, for example "wireless.client.diagnose".
type NextAction struct {
	Operation string          `json:"operation"`
	Arguments ActionArguments `json:"arguments"`
}

// ActionArguments pins the same environment outside a managed endpoint.
// Managed callers reuse their endpoint and must not supply an environment.
type ActionArguments struct {
	Query
	Environment string `json:"environment,omitempty"`
}
