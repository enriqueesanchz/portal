# Every target runs inside Docker; nothing is installed on the host.
# -T: no TTY, so targets also run where stdin is not a terminal (prek hooks,
# pipes); only make shell needs one.
RUN := UID=$(shell id -u) GID=$(shell id -g) docker compose -f docker/dev.compose.yaml run --rm
DEV := $(RUN) -T dev

.PHONY: build test vet lint lint-go lint-sh check bench e2e compare compare-tools report fuzz shell tidy down

# make build [GOOS=android GOARCH=arm64]: static binary in the repo root,
# named portal or portal-GOOS-GOARCH when cross-compiling.
GOOS ?=
GOARCH ?=
HOST_ARCH := $(subst aarch64,arm64,$(subst x86_64,amd64,$(shell uname -m)))
BIN := portal$(if $(GOOS)$(GOARCH),-$(or $(GOOS),linux)-$(or $(GOARCH),$(HOST_ARCH)))$(if $(filter windows,$(GOOS)),.exe)

build:
	$(DEV) env GOOS=$(GOOS) GOARCH=$(GOARCH) go build -trimpath -ldflags='-s -w' -o $(BIN) .

test:
	$(DEV) go test ./...
vet:
	$(DEV) sh -c 'test -z "$$(gofmt -l .)" && go vet ./...'
# Static checks (.golangci.yml: gofmt, vet, staticcheck and more), shell
# scripts, and go.mod/go.sum being tidy. prek runs these on commit.
lint: lint-go lint-sh
lint-go:
	$(DEV) sh -c 'golangci-lint run ./... && go mod tidy -diff'
lint-sh:
	$(DEV) shellcheck -x -S warning test/e2e/*.sh test/bench/*.sh
# Everything CI runs, except e2e.
check: lint test
bench:
	$(DEV) go test -run '^$$' -bench . -benchmem ./...
# make fuzz [FUZZTIME=1m]: run each fuzz target in turn; a crash lands in
# testdata/fuzz, where go test replays it from then on.
FUZZTIME ?= 30s
fuzz:
	$(DEV) sh -c 'for pkg in $$(go list ./internal/...); do \
	  for f in $$(go test -list "^Fuzz" $$pkg | grep ^Fuzz); do \
	    echo "$$pkg $$f"; go test -run "^$$" -fuzz "^$$f$$" -fuzztime $(FUZZTIME) $$pkg || exit 1; \
	  done; done'
tidy:
	$(DEV) go mod tidy
shell:
	$(RUN) dev sh
e2e:
	test/e2e/run.sh
# make report [REPORT_IN="FILE..."]: test/bench/out/report.html from one
# or more of run.sh's result files.
REPORT_IN ?= test/bench/out/results.tsv
report:
	$(DEV) sh -c 'go run ./test/bench/report $(REPORT_IN) > test/bench/out/report.html'
# compare portal with similar tools (test/bench); fetches them first.
compare-tools:
	$(DEV) test/bench/tools.sh
compare: compare-tools
	docker build -q -f docker/Dockerfile --target bench -t portal-bench .
	test/bench/run.sh
down:
	docker compose -f test/e2e/compose.yaml down -v --remove-orphans
	for p in $$(for c in "ps -a" "network ls"; do docker $$c --filter name=portal-e2e- \
		--format '{{.Label "com.docker.compose.project"}}'; done | sort -u); do docker compose -p $$p down -t 1; done
	docker compose -f test/bench/compose.yaml down -v --remove-orphans
