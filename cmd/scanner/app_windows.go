package main

import (
	"fmt"
	"os"
	"path/filepath"
	"syscall"
	"unsafe"
)

func startPlatformApp() (bool, error) {
	data := os.Getenv("LOCALAPPDATA")
	if data == "" {
		var err error
		data, err = os.UserConfigDir()
		if err != nil {
			return true, err
		}
	}
	return true, run(0, filepath.Join(data, "WebVuln Scanner", "Reports"), nil, openWindowsBrowser)
}

func openWindowsBrowser(address string) error {
	verb, _ := syscall.UTF16PtrFromString("open")
	target, err := syscall.UTF16PtrFromString(address)
	if err != nil {
		return err
	}
	shell := syscall.NewLazyDLL("shell32.dll").NewProc("ShellExecuteW")
	// ShellExecuteW returns a value greater than 32 on success.
	result, _, _ := shell.Call(0, uintptr(unsafe.Pointer(verb)), uintptr(unsafe.Pointer(target)), 0, 0, 1)
	if result <= 32 {
		return fmt.Errorf("Windows shell error %d", result)
	}
	return nil
}
