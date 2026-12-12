# Every target runs inside Docker; nothing is installed on the host.
DEV := UID=$(shell id -u) GID=$(shell id -g) docker compose -f docker/dev.compose.yaml run --rm dev

.PHONY: test vet bench e2e perf shell tidy down

test:
	$(DEV) go test ./...
vet:
	$(DEV) sh -c 'test -z "$$(gofmt -l .)" && go vet ./...'
bench:
	$(DEV) go test -run '^$$' -bench . -benchmem ./...
tidy:
	$(DEV) go mod tidy
shell:
	$(DEV) sh
e2e:
	test/e2e/run.sh
perf:
	test/e2e/run.sh perf
down:
	docker compose -f test/e2e/compose.yaml down -v --remove-orphans
