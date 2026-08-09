# Build flags:
#   -s -w      drop the symbol table and DWARF debug info. This is the single
#              biggest saving (~4.5 MB) and costs only symbolised stack
#              traces, which matter to a developer with the source, not to
#              someone running a released binary.
#   -trimpath  keep absolute build paths out of the binary. Small saving,
#              and it makes builds reproducible.

LDFLAGS := -s -w

BIN := link
DIST := dist

.PHONY: all build release linux windows windows-arm64 clean test check sizes

all: build

# Development build: keeps debug info so a panic gives a useful trace.
build:
	go build -o $(BIN) ./cmd/link

# Release builds, stripped.
release: linux windows

linux:
	@mkdir -p $(DIST)
	CGO_ENABLED=0 GOOS=linux GOARCH=amd64 \
		go build -trimpath -ldflags="$(LDFLAGS)" -o $(DIST)/$(BIN)-linux-amd64 ./cmd/link

windows:
	@mkdir -p $(DIST)
	CGO_ENABLED=0 GOOS=windows GOARCH=amd64 \
		go build -trimpath -ldflags="$(LDFLAGS)" -o $(DIST)/$(BIN)-windows-amd64.exe ./cmd/link

windows-arm64:
	@mkdir -p $(DIST)
	CGO_ENABLED=0 GOOS=windows GOARCH=arm64 \
		go build -trimpath -ldflags="$(LDFLAGS)" -o $(DIST)/$(BIN)-windows-arm64.exe ./cmd/link

test:
	go test ./... -race -count=1

# Vet both platforms: most of this tool is platform-specific.
check:
	go vet ./...
	GOOS=windows go vet ./...

sizes: release
	@ls -l $(DIST) | awk 'NR>1 {printf "%-34s %8.2f MB\n", $$9, $$5/1048576}'

clean:
	rm -rf $(BIN) $(DIST)
