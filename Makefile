# Shared gates come from the published go-standards; see standard.mk.
include standard.mk

CHECK_EXTRA := modverify

.PHONY: modverify scripted build corpus fuzz
modverify:
	$(GO) mod verify

# The CLI against a scripted H3C controller (net-connector connectortest):
# refresh, fallback, back-off, kick, block, blacklist list and watch. It
# runs against the local workspace checkouts (go.work) because it needs the
# session logout of net-connector after v0.10.3: in v0.10.3 Session.Close
# drops the stream without "quit". Add it to CHECK_EXTRA once wireless
# requires a net-connector release with CloseContext.
scripted:
	GOWORK=$(CURDIR)/go.work $(GO) test -race -count=1 -p 1 -tags scripted -run '^TestLive_' ./internal/cli

build:
	$(GO) build -o bin/wireless ./cmd/wireless

# Private corpus: real snapshots kept outside the repository.
corpus:
	WIRELESS_CORPUS="$(WIRELESS_CORPUS)" $(GO) test -count=1 -run '^TestPrivateCorpus$$' -v ./vendors/h3c

fuzz:
	$(GO) test -run '^$$' -fuzz FuzzDecode -fuzztime 60s ./vendors/h3c
