# Shared gates come from the published go-standards; see standard.mk.
include standard.mk

CHECK_EXTRA := modverify scripted cli-contract

.PHONY: modverify scripted cli-contract build corpus fuzz stability
modverify:
	$(GO) mod verify

scripted:
	$(GO) test -race -count=1 -tags scripted ./cmd/wireless ./internal/bootstrap ./internal/cli

cli-contract:
	@set -eu; tmp=$$(mktemp -d); trap 'rm -rf "$$tmp"' EXIT; \
	  $(GO) build -o "$$tmp/wireless" ./cmd/wireless; \
	  sdk=$$($(GO) list -m -f '{{.Dir}}' github.com/gatework/netops/v2); \
	  python3 "$$sdk/scripts/check-cli-contract.py" "$$tmp/wireless"

build:
	$(GO) build -o bin/wireless ./cmd/wireless

# Private corpus: real snapshots kept outside the repository.
corpus:
	@test -n "$$WIRELESS_CORPUS" || { echo 'WIRELESS_CORPUS is required' >&2; exit 2; }
	$(GO) test -count=1 -run '^TestPrivateCorpus$$' -v ./vendors/h3c

fuzz:
	$(GO) test -run '^$$' -fuzz FuzzDecode -fuzztime 60s ./vendors/h3c

# Deterministic, offline release rehearsals. No device transport or real corpus.
stability:
	$(GO) test -race -shuffle=on -count=3 -tags scripted -run '^Test(Watch|RoundGate|Live_watch|Live_noAuthorized|Live_station|Station|Journal|ConcurrentAppend|RestartAfter|Oversize|SQLiteTrend|HistoryPins|Current)' \
		./cmd/wireless ./internal/cli ./internal/bootstrap ./internal/workflow ./adapter/sightings ./adapter/observations
	$(GO) test -run '^$$' -bench '^Benchmark(Trend48h|StationDay|SQLiteTrend48h)$$' -benchmem -benchtime=1x -cpu=1 -count=1 ./trend ./roam ./adapter/observations

.PHONY: assurance inspect-schema inspect-examples
# Offline ticket replay, contract drift and allocation samples. No private input.
assurance:
	$(GO) test -count=1 -shuffle=on -run '^Test(ConfigInspection|InspectionContract|InspectionNativeArgv|PublishedSchemas|PublishedManagedExamples|RadioComparisons|ServiceEvidencePairwise|ClientRequiresComparableRadioAndBlockEvidence|RadioHealthRequiresRunningAPAndOperationalState|RefreshRepairsIncompleteTableWithinTTL|RefreshBacksOffAfterIncompleteDecode)' ./inspect ./internal/inspection ./operator ./diagnose ./health ./internal/workflow
	$(GO) test -run '^$$' -bench '^Benchmark(RadioPolicyResolution|CompareServiceGroup)$$' -benchmem -benchtime=200ms -cpu=1 -count=1 .


inspect-examples:
	$(GO) test -run '^Test(ConfigInspection|InspectionCLIAndRegistry)$$' ./operator -args -update-config-examples

inspect-schema:
	$(GO) test -run '^TestPublishedSchemas$$' ./internal/inspection -args -update-inspect-schemas
