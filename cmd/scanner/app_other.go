//go:build !windows

package main

func startPlatformApp() (bool, error) {
	return false, nil
}
