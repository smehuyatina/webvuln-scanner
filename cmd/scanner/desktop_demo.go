package main

import (
	"net"
	"net/http"
	"time"

	"webvuln-scanner/internal/demo"
	"webvuln-scanner/internal/web"
)

func startDesktopDemo() (*web.DemoSettings, func(), error) {
	listener, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		return nil, nil, err
	}
	dns, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
	if err != nil {
		listener.Close()
		return nil, nil, err
	}
	server := &http.Server{Handler: demo.Web(false), ReadHeaderTimeout: 3 * time.Second}
	go func() { _ = server.Serve(listener) }()
	go func() { _ = demo.ServeDNS(dns) }()
	return &web.DemoSettings{
		Target:   "http://" + listener.Addr().String(),
		Resolver: dns.LocalAddr().String(),
	}, func() {
		_ = listener.Close()
		_ = server.Close()
		_ = dns.Close()
	}, nil
}
