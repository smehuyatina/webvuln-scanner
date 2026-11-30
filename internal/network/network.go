package network

import (
	"context"
	"crypto/rand"
	"crypto/tls"
	"encoding/binary"
	"fmt"
	"net"
	"strconv"
	"strings"
	"time"

	"golang.org/x/net/dns/dnsmessage"
	"webvuln-scanner/internal/model"
	"webvuln-scanner/internal/scope"
)

func milliseconds(duration time.Duration) float64 {
	return float64(duration) / float64(time.Millisecond)
}

func TCP(ctx context.Context, host string, port int, inspectTLS bool) model.TCP {
	ctx, cancel := context.WithTimeout(ctx, 3*time.Second)
	defer cancel()
	result := model.TCP{Host: host, Port: port, Protocol: "TCP"}
	start := time.Now()
	conn, err := scope.Dial(ctx, "tcp", net.JoinHostPort(host, strconv.Itoa(port)))
	result.LatencyMS = milliseconds(time.Since(start))
	if err != nil {
		result.Error = err.Error()
		return result
	}
	defer conn.Close()
	result.Connected = true
	if inspectTLS {
		result.Protocol = "TCP + TLS"
		session := tls.Client(conn, &tls.Config{ServerName: host, MinVersion: tls.VersionTLS12})
		if err := session.HandshakeContext(ctx); err != nil {
			result.TLSError = err.Error()
			return result
		}
		state := session.ConnectionState()
		cert := state.PeerCertificates[0]
		result.TLS = &model.TLS{
			Version: tls.VersionName(state.Version), Subject: cert.Subject.String(),
			Issuer: cert.Issuer.String(), Expires: cert.NotAfter,
		}
	}
	return result
}

func UDP(ctx context.Context, resolver *net.UDPAddr, name string, recordType dnsmessage.Type) model.DNS {
	result := model.DNS{
		Resolver: resolver.String(), Name: name, Type: recordType.String(),
		Addresses: []string{},
	}
	code, err := query(ctx, resolver, name, recordType, &result)
	result.Code = code
	if err != nil {
		result.Error = err.Error()
	}
	return result
}

func query(ctx context.Context, resolver *net.UDPAddr, host string, recordType dnsmessage.Type, result *model.DNS) (string, error) {
	ctx, cancel := context.WithTimeout(ctx, 2*time.Second)
	defer cancel()
	if err := ctx.Err(); err != nil {
		return "", err
	}
	name, err := dnsmessage.NewName(strings.TrimSuffix(host, ".") + ".")
	if err != nil {
		return "", err
	}
	var idBytes [2]byte
	if _, err := rand.Read(idBytes[:]); err != nil {
		return "", err
	}
	result.ID = binary.BigEndian.Uint16(idBytes[:])
	question := dnsmessage.Question{Name: name, Type: recordType, Class: dnsmessage.ClassINET}
	packet, err := (&dnsmessage.Message{
		Header:    dnsmessage.Header{ID: result.ID, RecursionDesired: true},
		Questions: []dnsmessage.Question{question},
	}).Pack()
	if err != nil {
		return "", err
	}
	conn, err := net.DialUDP("udp", nil, resolver)
	if err != nil {
		return "", err
	}
	defer conn.Close()
	deadline, _ := ctx.Deadline()
	if err := conn.SetDeadline(deadline); err != nil {
		return "", err
	}
	stop := context.AfterFunc(ctx, func() { _ = conn.Close() })
	defer stop()
	start := time.Now()
	if _, err := conn.Write(packet); err != nil {
		return "", err
	}
	buffer := make([]byte, 4096)
	n, err := conn.Read(buffer)
	result.LatencyMS = milliseconds(time.Since(start))
	if err != nil {
		if ctx.Err() != nil {
			return "", ctx.Err()
		}
		return "", err
	}
	var response dnsmessage.Message
	if err := response.Unpack(buffer[:n]); err != nil {
		return "", fmt.Errorf("malformed DNS response: %w", err)
	}
	if !response.Response || response.ID != result.ID || response.OpCode != 0 ||
		len(response.Questions) != 1 || !sameQuestion(response.Questions[0], question) {
		return "", fmt.Errorf("DNS response does not match the request")
	}
	code := response.RCode.String()
	if response.Truncated {
		return code, fmt.Errorf("truncated UDP response")
	}
	if response.RCode != dnsmessage.RCodeSuccess {
		return code, fmt.Errorf("resolver returned %s", code)
	}
	// Follow only CNAMEs anchored to the requested name.
	names := map[string]bool{strings.ToLower(name.String()): true}
	for range response.Answers {
		added := false
		for _, answer := range response.Answers {
			alias, ok := answer.Body.(*dnsmessage.CNAMEResource)
			if ok && answer.Header.Class == dnsmessage.ClassINET && names[strings.ToLower(answer.Header.Name.String())] {
				target := strings.ToLower(alias.CNAME.String())
				added = added || !names[target]
				names[target] = true
			}
		}
		if !added {
			break
		}
	}
	for _, answer := range response.Answers {
		if answer.Header.Class != dnsmessage.ClassINET || answer.Header.Type != recordType ||
			!names[strings.ToLower(answer.Header.Name.String())] {
			continue
		}
		switch record := answer.Body.(type) {
		case *dnsmessage.AResource:
			result.Addresses = append(result.Addresses, net.IP(record.A[:]).String())
		case *dnsmessage.AAAAResource:
			result.Addresses = append(result.Addresses, net.IP(record.AAAA[:]).String())
		}
	}
	return code, nil
}

func sameQuestion(a, b dnsmessage.Question) bool {
	return a.Class == b.Class && a.Type == b.Type && strings.EqualFold(a.Name.String(), b.Name.String())
}
