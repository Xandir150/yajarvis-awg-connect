// SPDX-License-Identifier: GPL-3.0-or-later
package main

import (
	"bytes"
	"encoding/base64"
	"errors"
	"syscall"

	awgconn "github.com/amnezia-vpn/amneziawg-go/v3/conn"
	awgdevice "github.com/amnezia-vpn/amneziawg-go/v3/device"
	"github.com/amnezia-vpn/amneziawg-go/v3/tun/netstack"
	wp "github.com/bropines/awg-wireproxy"
	"io"
	"mime/multipart"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

type fakeWizard struct {
	file   string
	checks int
}

func (f *fakeWizard) importConfig(s string) (string, error) {
	f.file = s
	return "socks5://jarvis:synthetic@127.0.0.1:25345", nil
}
func (f *fakeWizard) check() string {
	f.checks++
	return "VPN подтверждён: тестовый ответ"
}
func fileRequest(t *testing.T, path, origin, token, name, data string) *http.Request {
	t.Helper()
	var b bytes.Buffer
	w := multipart.NewWriter(&b)
	if token != "" {
		if e := w.WriteField("csrf", token); e != nil {
			t.Fatal(e)
		}
	}
	f, e := w.CreateFormFile("conf", name)
	if e != nil {
		t.Fatal(e)
	}
	io.WriteString(f, data)
	w.Close()
	r := httptest.NewRequest("POST", "http://192.168.1.1:1234"+path, &b)
	r.Header.Set("Origin", origin)
	r.Header.Set("Content-Type", w.FormDataContentType())
	return r
}
func TestWizardFileImport(t *testing.T) {
	f := &fakeWizard{}
	origin := "http://192.168.1.1:1234"
	path := "/a-secret-test/"
	csrf := strings.Repeat("a", 64)
	h := newWizardHandler(f, "192.168.1.1:1234", origin, path, csrf)
	for _, tc := range []struct {
		path, origin, name, data string
		want                     int
	}{{"/invalid/", origin, "test.conf", sample(), 404}, {path, "http://other.example", "test.conf", sample(), 403}, {path, origin, "test.txt", sample(), 400}, {path, origin, "test.conf", strings.Repeat("a", 65537), 400}, {path, origin, "test.conf", sample(), 200}, {path, origin, "test.conf", sample(), 409}} {
		w := httptest.NewRecorder()
		h.ServeHTTP(w, fileRequest(t, tc.path, tc.origin, csrf, tc.name, tc.data))
		if w.Code != tc.want {
			t.Fatalf("status %d expected %d", w.Code, tc.want)
		}
		if strings.Contains(w.Body.String(), "PrivateKey") {
			t.Fatal("config leaked")
		}
	}
	if f.file != sample() {
		t.Fatal("file was altered")
	}
	r := httptest.NewRequest("POST", origin+path+"check", strings.NewReader("csrf="+csrf))
	r.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	r.Header.Set("Origin", origin)
	w := httptest.NewRecorder()
	h.ServeHTTP(w, r)
	if w.Code != 200 || f.checks != 1 || !strings.Contains(w.Body.String(), "VPN подтверждён") {
		t.Fatal("check missing")
	}
}
func TestPrivateProfile(t *testing.T) {
	p := filepath.Join(t.TempDir(), "profile.json")
	s, e := randomSecret(24)
	if e != nil || len(s) != 48 {
		t.Fatal("password generator")
	}
	if e = saveProfile(p, savedProfile{Config: sample(), Password: s}); e != nil {
		t.Fatal(e)
	}
	f, e := os.Stat(p)
	if e != nil || f.Mode().Perm() != 0600 {
		t.Fatal("profile permissions")
	}
	if _, e = validateConfig(sample()); e != nil {
		t.Fatal(e)
	}
	if _, e = validateConfig(sample() + "\nPostUp = shell"); e == nil {
		t.Fatal("unsafe directive accepted")
	}
}

// Regression for actual browser behavior: referrer-policy no-referrer can yield Origin:null.
func TestWizardBrowserPrivacyAndCSRF(t *testing.T) {
	origin := "http://192.168.1.1:1234"
	path := "/secret-wizard/"
	token := strings.Repeat("b", 64)
	for _, tc := range []struct {
		name, origin, site, token string
		want                      int
	}{
		{"same origin", origin, "same-origin", token, 200},
		{"browser null origin", "null", "", token, 200},
		{"browser omitted origin", "", "", token, 200},
		{"null with same-origin metadata", "null", "same-origin", token, 200},
		{"null without token", "null", "", "", 403},
		{"no origin and wrong token", "", "", strings.Repeat("x", 64), 403},
		{"same origin wrong token", origin, "same-origin", strings.Repeat("x", 64), 403},
		{"other site even with token", "http://foreign.example", "", token, 403},
		{"cross-site with null", "null", "cross-site", token, 403},
		{"same-site but different origin", "null", "same-site", token, 403},
	} {
		t.Run(tc.name, func(t *testing.T) {
			f := &fakeWizard{}
			h := newWizardHandler(f, "192.168.1.1:1234", origin, path, token)
			get := httptest.NewRecorder()
			h.ServeHTTP(get, httptest.NewRequest("GET", origin+path, nil))
			if !strings.Contains(get.Body.String(), "name=\"csrf\" value=\""+token+"\"") {
				t.Fatal("form token missing")
			}
			r := fileRequest(t, path, tc.origin, tc.token, "wg.conf", sample())
			if tc.origin == "" {
				r.Header.Del("Origin")
			}
			if tc.site != "" {
				r.Header.Set("Sec-Fetch-Site", tc.site)
			}
			w := httptest.NewRecorder()
			h.ServeHTTP(w, r)
			if w.Code != tc.want {
				t.Fatalf("status %d expected %d", w.Code, tc.want)
			}
			if tc.want != 200 && f.file != "" {
				t.Fatal("unauthorized import")
			}
			if tc.want == 200 && f.file != sample() {
				t.Fatal("lost config")
			}
		})
	}
}
func TestWizardCheckRequiresFormToken(t *testing.T) {
	origin := "http://192.168.1.1:1234"
	path := "/check-form/"
	token := strings.Repeat("c", 64)
	f := &fakeWizard{}
	h := newWizardHandler(f, "192.168.1.1:1234", origin, path, token)
	w := httptest.NewRecorder()
	h.ServeHTTP(w, fileRequest(t, path, "null", token, "wg.conf", sample()))
	if w.Code != 200 {
		t.Fatal("import failed")
	}
	for _, tc := range []struct {
		token, origin string
		want          int
	}{{"", "null", 403}, {token, "https://foreign.example", 403}, {token, "null", 200}} {
		r := httptest.NewRequest("POST", origin+path+"check", strings.NewReader("csrf="+tc.token))
		r.Header.Set("Content-Type", "application/x-www-form-urlencoded")
		r.Header.Set("Origin", tc.origin)
		w := httptest.NewRecorder()
		h.ServeHTTP(w, r)
		if w.Code != tc.want {
			t.Fatalf("check status %d", w.Code)
		}
	}
	if f.checks != 1 {
		t.Fatal("unauthorized check triggered")
	}
}

// Synthetic AmneziaWG 3.x export exercising the same field types as desktop exports.
// No actual server, subscription data, user configuration, or keys are included.
func sampleAWGv3() string {
	k := base64.StdEncoding.EncodeToString(bytes.Repeat([]byte{7}, 32))
	s := strings.Replace(sample(), "S1 = 20\nS2 = 40", "S1 = 12\nS2 = 12\nS3 = 12\nS4 = 12", 1)
	s = strings.Replace(s, "[Peer]", "I1 = <r 4><b 0xaabbccdd>\nHeaderProtectionKey = "+k+"\nRekeyAfterTime = 100-110\nRekeyTimeout = 5-7\nRejectAfterTime = 150-180\nKeepaliveTimeout = 5-15\nMaxHandshakeAttempts = 15-20\nRandomTrailers = on\nDisableCookies = on\n[Peer]\nPresharedKey = "+k, 1)
	s = strings.Replace(s, "DNS = 1.1.1.1", "DNS = 1.1.1.1, 1.0.0.1", 1)
	s = strings.Replace(s, "AllowedIPs = 0.0.0.0/0", "AllowedIPs = 0.0.0.0/0, ::/0", 1)
	s = strings.Replace(s, "PersistentKeepalive = 25", "PersistentKeepalive = 25-35", 1)
	return strings.Replace(s, "192.0.2.1:51820", "127.0.0.1:51820", 1)
}
func TestAWGv3NativeExportBoolean(t *testing.T) {
	for _, tc := range []struct{ input, want string }{
		{"on", "true"}, {"off", "false"}, {"ON", "true"}, {"OFF", "false"}, {"true", "true"}, {"false", "false"}, {"1", "true"}, {"0", "false"},
	} {
		raw := strings.ReplaceAll(sampleAWGv3(), " = on", " = "+tc.input)
		n, e := validateConfig(raw)
		if e != nil {
			t.Fatalf("native export boolean %s failed: %v", tc.input, e)
		}
		if !strings.Contains(n, "RandomTrailers = "+tc.want) || !strings.Contains(n, "DisableCookies = "+tc.want) {
			t.Fatalf("normalization missing: %s", tc.input)
		}
	}
	raw := strings.Replace(sampleAWGv3(), "RandomTrailers = on", "RandomTrailers = PRIVATE_VALUE", 1)
	_, e := validateConfig(raw)
	if e == nil || !strings.Contains(e.Error(), "RandomTrailers") || strings.Contains(e.Error(), "PRIVATE_VALUE") {
		t.Fatal("invalid option not safely identified")
	}
}
func sampleAWGv3Parsed(t *testing.T) *wp.Configuration {
	t.Helper()
	n, e := validateConfig(sampleAWGv3())
	if e != nil {
		t.Fatal(e)
	}
	f, e := os.CreateTemp(t.TempDir(), "synthetic-*.conf")
	if e != nil {
		t.Fatal(e)
	}
	if _, e = f.WriteString(n); e != nil {
		t.Fatal(e)
	}
	if e = f.Close(); e != nil {
		t.Fatal(e)
	}
	c, e := wp.ParseConfig(f.Name())
	if e != nil {
		t.Fatal(e)
	}
	return c
}
func TestAWGv3DeviceConfiguration(t *testing.T) {
	c := sampleAWGv3Parsed(t)
	setting, e := wp.CreateIPCRequest(c.Device)
	if e != nil {
		t.Fatal(e)
	}
	tun, _, e := netstack.CreateNetTUN(setting.DeviceAddr, setting.DNS, setting.MTU)
	if e != nil {
		t.Fatal(e)
	}
	dev := awgdevice.NewDevice(tun, awgconn.NewDefaultBind(), awgdevice.NewLogger(0, ""))
	defer dev.Close()
	if e = dev.IpcSet(setting.IpcRequest); e != nil {
		t.Fatal("device rejected synthetic native export", e)
	}
}
func TestAWGv3WizardLocalTunnel(t *testing.T) {
	// Network sandbox may deny the UDP/netlink operation at Dev.Up; verify
	// independently before testing the full wizard so unrelated failures fail.
	c := sampleAWGv3Parsed(t)
	vt, e := wp.StartWireguard(c, 0)
	if errors.Is(e, syscall.EPERM) || errors.Is(e, syscall.EACCES) {
		t.Skip("environment prohibits network device start; device configuration tested separately")
	}
	if e != nil {
		t.Fatal(e)
	}
	vt.Dev.Close()

	a := newApp(filepath.Join(t.TempDir(), "profile.json"))
	defer a.close()
	origin := "http://192.168.1.1:1234"
	path := "/synthetic-awg3/"
	csrf := strings.Repeat("c", 64)
	h := newWizardHandler(a, "192.168.1.1:1234", origin, path, csrf)
	w := httptest.NewRecorder()
	h.ServeHTTP(w, fileRequest(t, path, "null", csrf, "synthetic.conf", sampleAWGv3()))
	if w.Code != 200 || a.b.tun == nil || !strings.Contains(w.Body.String(), "Профиль сохранён") {
		t.Fatalf("full wizard import failed: HTTP %d status %s", w.Code, a.status())
	}
	if _, e := os.Stat(a.path); e != nil {
		t.Fatal("profile not saved", e)
	}
	if !strings.Contains(a.profile.Config, "RandomTrailers = true") {
		t.Fatal("profile did not normalize export")
	}
}
