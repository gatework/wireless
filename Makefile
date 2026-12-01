# Shared gates come from the published go-standards; see standard.mk.
include standard.mk

# Use the sibling netops checkout when a local Go workspace is present.
ifneq ($(wildcard go.work),)
export GOWORK := $(CURDIR)/go.work
endif

# archcheck resolves its rules against a single module.
arch: export GOWORK := off

CHECK_EXTRA := modverify scripted

.PHONY: modverify scripted build corpus fuzz
modverify:
	$(GO) mod verify

scripted:
	$(GO) test -race -count=1 -tags scripted -run '^TestLive_' ./internal/cli

build:
	$(GO) build -o bin/wireless ./cmd/wireless

# Private corpus: real snapshots kept outside the repository.
corpus:
	WIRELESS_CORPUS="$(WIRELESS_CORPUS)" $(GO) test -count=1 -run '^TestPrivateCorpus$$' -v ./vendors/h3c

fuzz:
	$(GO) test -run '^$$' -fuzz FuzzDecode -fuzztime 60s ./vendors/h3c
