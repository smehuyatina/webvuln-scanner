package main

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"io"
	"log"
	"net"
	"net/http"
	"os"
	"os/signal"
	"strconv"
	"syscall"
	"time"

	"webvuln-scanner/internal/report"
	"webvuln-scanner/internal/scan"
	"webvuln-scanner/internal/web"
)

func main() {
	if len(os.Args) == 1 {
		handled, err := startPlatformApp()
		if err != nil {
			log.Fatal(err)
		}
		if handled {
			return
		}
	}
	port := flag.Int("port", 8080, "Loopback dashboard port (0 selects a free port)")
	data := flag.String("data", "data", "Directory for saved JSON reports")
	desktop := flag.Bool("desktop", false, "Exit when the desktop launcher's input pipe closes")
	flag.Parse()
	var launcherClosed <-chan struct{}
	if *desktop {
		done := make(chan struct{})
		launcherClosed = done
		go func() {
			_, _ = io.Copy(io.Discard, os.Stdin)
			close(done)
		}()
	}
	if err := run(*port, *data, launcherClosed, nil); err != nil {
		log.Fatal(err)
	}
}

func run(port int, dataDir string, launcherClosed <-chan struct{}, openDashboard func(string) error) error {
	store, err := report.Open(dataDir)
	if err != nil {
		return err
	}
	listener, err := net.Listen("tcp4", net.JoinHostPort("127.0.0.1", strconv.Itoa(port)))
	if err != nil {
		return err
	}
	defer listener.Close()
	host := listener.Addr().String()
	manager := scan.New(store)
	var lab *web.DemoSettings
	if launcherClosed != nil || openDashboard != nil {
		settings, closeLab, err := startDesktopDemo()
		if err != nil {
			return err
		}
		defer closeLab()
		lab = settings
	}
	server := &http.Server{
		Handler: web.HandlerWithDemo(manager, store, host, lab), ReadHeaderTimeout: 3 * time.Second,
		ReadTimeout: 8 * time.Second, WriteTimeout: 40 * time.Second, IdleTimeout: 30 * time.Second,
		MaxHeaderBytes: 32 * 1024,
	}
	signals, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	errs := make(chan error, 1)
	dashboard := "http://" + host
	fmt.Println("WebVuln Scanner dashboard at " + dashboard)
	go func() { errs <- server.Serve(listener) }()
	if openDashboard != nil {
		fmt.Println("Keep this window open while using the scanner. Press Ctrl+C to stop.")
		if err := openDashboard(dashboard); err != nil {
			log.Printf("Could not open the browser. Open %s manually. %v", dashboard, err)
		}
	}
	select {
	case err := <-errs:
		if !errors.Is(err, http.ErrServerClosed) {
			return err
		}
	case <-signals.Done():
	case <-launcherClosed:
	}
	shutdown, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	return errors.Join(server.Shutdown(shutdown), manager.Shutdown(shutdown))
}
