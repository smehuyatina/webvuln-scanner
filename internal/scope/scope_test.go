package scope

import (
	"net/url"
	"testing"
)

func TestNormalize(t *testing.T) {
	for input, want := range map[string]string{
		"HTTP://LOCALHOST:80#top":               "http://localhost/",
		"https://[::1]:443/a%2Fb":               "https://[::1]/a%2Fb",
		"http://127.0.0.1:008090/?query=test#x": "http://127.0.0.1:8090/?query=test",
	} {
		raw, err := url.Parse(input)
		if err != nil {
			t.Fatal(err)
		}
		got, err := Normalize(raw)
		if err != nil || got.String() != want {
			t.Errorf("Normalize(%q) = %v, %v, want %s", input, got, err, want)
		}
	}
}

func TestRejectOutsideScope(t *testing.T) {
	for _, target := range []string{"http://192.168.0.1", "http://169.254.169.254", "http://localhost.example.test", "file:///etc/hosts", "http://name@localhost", "http://localhost:65536"} {
		raw, err := url.Parse(target)
		if err != nil {
			t.Fatal(err)
		}
		if _, err := Normalize(raw); err == nil {
			t.Errorf("accepted %s", target)
		}
	}
}
