SERVICES := gateway user-svc provider-svc session-svc signaling-svc safety-svc billing-svc risk-svc notify-svc admin-svc
OUT := ../.run/bin

.PHONY: all build fmt vet test run clean

all: fmt vet build

build:
	@mkdir -p $(OUT)
	@for s in $(SERVICES); do \
		echo "building $$s"; \
		go build -o $(OUT)/$$s ./cmd/$$s || exit 1; \
	done

fmt:
	gofmt -w ./internal ./cmd

vet:
	go vet ./...

test:
	go test ./...

run: build
	@bash ../scripts/start.sh

clean:
	rm -rf $(OUT)
