APP := build/WebVuln Scanner.app
MACOS_TARGET := 13.0

.PHONY: desktop
desktop:
	mkdir -p build/native "$(APP)/Contents/MacOS" "$(APP)/Contents/Resources"
	CGO_ENABLED=0 GOOS=darwin GOARCH=arm64 go build -trimpath -o build/native/scanner-arm64 ./cmd/scanner
	CGO_ENABLED=0 GOOS=darwin GOARCH=amd64 go build -trimpath -o build/native/scanner-x86_64 ./cmd/scanner
	xcrun swiftc -parse-as-library -O -target arm64-apple-macos$(MACOS_TARGET) desktop/main.swift -o build/native/launcher-arm64
	xcrun swiftc -parse-as-library -O -target x86_64-apple-macos$(MACOS_TARGET) desktop/main.swift -o build/native/launcher-x86_64
	xcrun lipo -create build/native/scanner-arm64 build/native/scanner-x86_64 -output "$(APP)/Contents/Resources/scanner"
	xcrun lipo -create build/native/launcher-arm64 build/native/launcher-x86_64 -output "$(APP)/Contents/MacOS/WebVuln Scanner"
	cp desktop/Info.plist "$(APP)/Contents/Info.plist"
	codesign --force --sign - "$(APP)/Contents/Resources/scanner"
	codesign --force --sign - "$(APP)"
	codesign --verify --deep --strict "$(APP)"
