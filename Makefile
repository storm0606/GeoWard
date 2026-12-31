.PHONY: test vet build linux
test:
	go test -count=1 ./...
vet:
	go vet ./...
build:
	mkdir -p .build
	go build -trimpath -o .build/geoward ./cmd/geoward
linux:
	mkdir -p .build
	CGO_ENABLED=0 GOOS=linux GOARCH=amd64 go build -trimpath -o .build/geoward-linux-amd64 ./cmd/geoward
	CGO_ENABLED=0 GOOS=linux GOARCH=arm64 go build -trimpath -o .build/geoward-linux-arm64 ./cmd/geoward

.PHONY: enhanced enhanced-linux
enhanced:
	mkdir -p .build
	cd enhanced && go build -trimpath -o ../.build/geoward-waf .
enhanced-linux:
	mkdir -p .build
	cd enhanced && CGO_ENABLED=0 GOOS=linux GOARCH=amd64 go build -trimpath -o ../.build/geoward-waf-linux-amd64 .
	cd enhanced && CGO_ENABLED=0 GOOS=linux GOARCH=arm64 go build -trimpath -o ../.build/geoward-waf-linux-arm64 .
