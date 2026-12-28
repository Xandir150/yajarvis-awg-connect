// SPDX-License-Identifier: GPL-3.0-or-later
package main

import (
	"context"
	"crypto/rand"
	"crypto/subtle"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"html/template"
	"io"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"time"

	wp "github.com/bropines/awg-wireproxy"
)

// State is private to the plugin data directory, not ordinary visible panel settings.
type savedProfile struct {
	Config   string `json:"config"`
	Password string `json:"password"`
}
type appState struct {
	mu        sync.Mutex
	b         *bridge
	path      string
	profile   savedProfile
	wizard    *http.Server
	wizardURL string
	closed    bool
}

func newApp(path string) *appState {
	return &appState{b: &bridge{status: "Конфигурация ещё не загружена"}, path: path}
}
func randomSecret(n int) (string, error) {
	b := make([]byte, n)
	if _, e := rand.Read(b); e != nil {
		return "", e
	}
	return hex.EncodeToString(b), nil
}
func saveProfile(path string, p savedProfile) error {
	data, e := json.Marshal(p)
	if e != nil {
		return e
	}
	defer clear(data)
	f, e := os.CreateTemp(filepath.Dir(path), ".profile-*")
	if e != nil {
		return e
	}
	defer os.Remove(f.Name())
	if e = f.Chmod(0600); e == nil {
		_, e = f.Write(data)
	}
	if e == nil {
		e = f.Sync()
	}
	ce := f.Close()
	if e != nil {
		return e
	}
	if ce != nil {
		return ce
	}
	return os.Rename(f.Name(), path)
}
func (a *appState) load() {
	a.mu.Lock()
	defer a.mu.Unlock()
	if a.closed {
		return
	}
	f, e := os.Open(a.path)
	if errors.Is(e, os.ErrNotExist) {
		return
	}
	if e != nil {
		a.b.setStatus("Не удалось прочитать профиль")
		return
	}
	defer f.Close()
	info, e := f.Stat()
	if e != nil || !info.Mode().IsRegular() || info.Mode().Perm()&0077 != 0 || info.Size() > 150000 {
		a.b.setStatus("Небезопасный или повреждённый профиль")
		return
	}
	var p savedProfile
	if json.NewDecoder(io.LimitReader(f, 150001)).Decode(&p) != nil || len(p.Password) != 48 {
		a.b.setStatus("Профиль повреждён")
		return
	}
	a.profile = p
	a.apply(p)
}
func (a *appState) apply(p savedProfile) bool {
	a.b.configure(settings{Enabled: true, ConfigB64: base64.StdEncoding.EncodeToString([]byte(p.Config)), Password: p.Password})
	return a.b.tun != nil
}
func validateConfig(raw string) (string, error) {
	normalized, e := normalizeConfig(raw)
	if e != nil {
		return "", e
	}
	f, e := os.CreateTemp("", "awg-validate-*.conf")
	if e != nil {
		return "", errors.New("Не удалось проверить файл")
	}
	defer os.Remove(f.Name())
	_, e = f.WriteString(normalized)
	ce := f.Close()
	if e != nil || ce != nil {
		return "", errors.New("Не удалось проверить файл")
	}
	p, e := wp.ParseConfig(f.Name())
	if e != nil || len(p.Routines) != 0 {
		return "", errors.New("Проверьте ключи, адрес, DNS, Endpoint и формат AmneziaWG")
	}
	return normalized, nil
}
func (a *appState) importConfig(raw string) (string, error) {
	normalized, e := validateConfig(raw)
	if e != nil {
		return "", e
	}
	a.mu.Lock()
	defer a.mu.Unlock()
	if a.closed {
		return "", errors.New("Плагин выключен")
	}
	old := a.profile
	p := savedProfile{Config: normalized, Password: old.Password}
	if p.Password == "" {
		p.Password, e = randomSecret(24)
		if e != nil {
			return "", errors.New("Не удалось создать пароль")
		}
	}
	if !a.apply(p) {
		failure := a.b.getStatus()
		if old.Config != "" {
			a.apply(old)
		}
		return "", errors.New(failure)
	}
	if e = saveProfile(a.path, p); e != nil {
		a.b.stop()
		if old.Config != "" {
			a.apply(old)
		}
		return "", errors.New("Не удалось сохранить профиль")
	}
	a.profile = p
	return a.socksLink(), nil
}
func (a *appState) socksLink() string {
	if a.profile.Password == "" {
		return ""
	}
	return fmt.Sprintf("socks5://jarvis:%s@127.0.0.1:%d", a.profile.Password, defaultPort)
}
func (a *appState) status() string { a.mu.Lock(); defer a.mu.Unlock(); return a.b.getStatus() }
func (a *appState) check() string {
	a.mu.Lock()
	defer a.mu.Unlock()
	if a.b.tun == nil {
		return "Сначала загрузите конфигурацию"
	}
	// A real TLS request through the userspace tunnel, never through the system network.
	t := &http.Transport{DialContext: a.b.tun.Tnet.DialContext, DisableKeepAlives: true}
	defer t.CloseIdleConnections()
	c := &http.Client{Transport: t, Timeout: 9 * time.Second, CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
	req, e := http.NewRequestWithContext(context.Background(), http.MethodHead, "https://example.com/", nil)
	if e != nil {
		return "Не удалось подготовить проверку"
	}
	start := time.Now()
	r, e := c.Do(req)
	if e != nil {
		msg := "Туннель запущен, но проверка HTTPS не прошла. Проверьте конфиг и доступность сервера."
		a.b.setStatus(msg)
		return msg
	}
	r.Body.Close()
	msg := fmt.Sprintf("VPN подтверждён: HTTPS через туннель, %d мс. Теперь проверьте голосовой сервис в штатном VPN.", time.Since(start).Milliseconds())
	a.b.setStatus(msg)
	return msg
}
func privateIPv4() []string {
	list, _ := net.Interfaces()
	var out []string
	for _, it := range list {
		if it.Flags&net.FlagUp == 0 || it.Flags&net.FlagLoopback != 0 {
			continue
		}
		addrs, _ := it.Addrs()
		for _, addr := range addrs {
			ip, _, e := net.ParseCIDR(addr.String())
			if e == nil && ip.To4() != nil && ip.IsPrivate() {
				out = append(out, ip.String())
			}
		}
	}
	return out
}
func (a *appState) openWizard(ip string) (string, error) {
	a.mu.Lock()
	defer a.mu.Unlock()
	if a.closed {
		return "", errors.New("Плагин выключен")
	}
	allowed := false
	for _, x := range privateIPv4() {
		if x == ip {
			allowed = true
		}
	}
	if !allowed {
		return "", errors.New("Не найден локальный адрес колонки")
	}
	if a.wizard != nil {
		a.wizard.Close()
	}
	ln, e := net.Listen("tcp4", net.JoinHostPort(ip, "0"))
	if e != nil {
		return "", errors.New("Не удалось открыть окно импорта")
	}
	token, e := randomSecret(32)
	if e != nil {
		ln.Close()
		return "", e
	}
	host := ln.Addr().String()
	origin := "http://" + host
	path := "/" + token + "/"
	csrf, e := randomSecret(32)
	if e != nil {
		ln.Close()
		return "", e
	}
	page := newWizardHandler(a, host, origin, path, csrf)
	server := &http.Server{Handler: page, ReadHeaderTimeout: 4 * time.Second, ReadTimeout: 15 * time.Second, WriteTimeout: 25 * time.Second, IdleTimeout: 15 * time.Second, MaxHeaderBytes: 8192}
	a.wizard = server
	a.wizardURL = origin + path
	go func() { _ = server.Serve(ln) }()
	time.AfterFunc(5*time.Minute, func() { server.Close() })
	return a.wizardURL, nil
}
func (a *appState) close() {
	a.mu.Lock()
	defer a.mu.Unlock()
	a.closed = true
	if a.wizard != nil {
		a.wizard.Close()
	}
	a.b.stop()
}

type pageData struct {
	Message, Link, Path, Nonce, CSRF string
	Success                          bool
}

var wizardPage = template.Must(template.New("wizard").Parse(`<!doctype html><html lang="ru"><meta charset="utf-8"><meta name="viewport" content="width=device-width, initial-scale=1"><title>AWG Connect</title><style>body{background:#edf1f8;font:16px system-ui,sans-serif;color:#14243b;margin:0;padding:24px}main{max-width:560px;margin:6vh auto;background:white;border-radius:20px;padding:26px;box-shadow:0 12px 40px #bcc5d740}h1{font-size:28px;margin:6px 0 15px}p{line-height:1.55}input,button{box-sizing:border-box;width:100%;font:inherit;margin:10px 0;padding:14px;border:1px solid #c0cede;border-radius:10px}button{background:#2456cd;color:white;border:0;font-weight:650}input[readonly]{font-family:monospace}.notice{background:#eef4ff;padding:12px;border-radius:10px;overflow-wrap:anywhere}small{color:#53657c}label{font-weight:600}</style><main><small>YaJarvis • независимый плагин</small><h1>AWG Connect</h1>{{if .Message}}<p class="notice" role="status">{{.Message}}</p>{{end}}{{if not .Success}}<p>Выберите отдельный конфигурационный файл AmneziaWG или WireGuard. Пароль локального прокси будет создан автоматически.</p><form method="post" enctype="multipart/form-data" action="{{.Path}}"><input type="hidden" name="csrf" value="{{.CSRF}}"><label for="conf">Файл конфигурации</label><input id="conf" name="conf" type="file" accept=".conf" required><button>Подключить</button></form><small>Работайте только в доверенной домашней сети. Окно действует 5 минут.</small>{{else}}<h2>Профиль сохранён</h2><p>Первый раз скопируйте готовую ссылку в штатный VPN YaJarvis → «Ссылка». При смене конфигурации она не изменится.</p><label for="link">Готовая SOCKS5-ссылка</label><input id="link" readonly value="{{.Link}}"><button id="copy-link" type="button">Копировать ссылку</button><script nonce="{{.Nonce}}">document.getElementById("copy-link").addEventListener("click",async function(){const input=document.getElementById("link");let ok=false;try{if(navigator.clipboard&&window.isSecureContext){await navigator.clipboard.writeText(input.value);ok=true}}catch(e){}if(!ok){input.focus();input.select();input.setSelectionRange(0,input.value.length);try{ok=document.execCommand("copy")}catch(e){}}this.textContent=ok?"Ссылка скопирована":"Скопируйте выделенную ссылку вручную"});</script><small>Не отправляйте ссылку в чат. Выберите нужные ИИ-сервисы в штатном VPN.</small><form method="post" action="{{.Path}}check"><input type="hidden" name="csrf" value="{{.CSRF}}"><button>Проверить VPN</button></form>{{end}}</main></html>`))

type wizardBackend interface {
	importConfig(string) (string, error)
	check() string
}

// Origin may be absent or literally null for normal same-origin HTML form
// POSTs under Referrer-Policy: no-referrer. A separate random form token is
// mandatory even when Origin is correct. Explicit cross-origin metadata fails closed.
func allowsWizardPOST(r *http.Request, origin string) bool {
	o := r.Header.Values("Origin")
	if len(o) > 1 {
		return false
	}
	if len(o) == 1 && o[0] != "" && o[0] != "null" && o[0] != origin {
		return false
	}
	site := r.Header.Values("Sec-Fetch-Site")
	if len(site) > 1 {
		return false
	}
	return len(site) == 0 || site[0] == "" || site[0] == "same-origin"
}
func csrfMatches(value, expected string) bool {
	return len(expected) == 64 && subtle.ConstantTimeCompare([]byte(value), []byte(expected)) == 1
}
func newWizardHandler(a wizardBackend, host, origin, path, csrf string) http.Handler {
	var mu sync.Mutex
	imported := false
	link := ""
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Cache-Control", "no-store")
		w.Header().Set("Referrer-Policy", "no-referrer")
		w.Header().Set("X-Content-Type-Options", "nosniff")
		nonce, e := randomSecret(16)
		if e != nil {
			http.Error(w, "Не удалось открыть мастер", 500)
			return
		}
		w.Header().Set("Content-Security-Policy", "default-src 'none'; script-src 'nonce-"+nonce+"'; style-src 'unsafe-inline'; form-action 'self'; frame-ancestors 'none'; base-uri 'none'")
		if r.Host != host || (r.URL.Path != path && r.URL.Path != path+"check") {
			http.NotFound(w, r)
			return
		}
		if r.Method != "GET" && r.Method != "POST" {
			http.Error(w, "Недопустимый метод", 405)
			return
		}
		if r.Method == "POST" && !allowsWizardPOST(r, origin) {
			http.Error(w, "Запрос разрешён только из открытого мастера", 403)
			return
		}
		mu.Lock()
		defer mu.Unlock()
		d := pageData{Path: path, Success: imported, Link: link, Nonce: nonce, CSRF: csrf}
		if r.Method == "POST" && r.URL.Path == path+"check" {
			r.Body = http.MaxBytesReader(w, r.Body, 1024)
			if e := r.ParseForm(); e != nil || len(r.PostForm["csrf"]) != 1 || !csrfMatches(r.PostForm.Get("csrf"), csrf) {
				http.Error(w, "Откройте свежий мастер и повторите проверку", 403)
				return
			}
			if !imported {
				http.Error(w, "Сначала импортируйте файл", 400)
				return
			}
			d.Message = a.check()
		} else if r.Method == "POST" {
			if imported {
				http.Error(w, "Импорт уже выполнен. Откройте новый мастер в панели", 409)
				return
			}
			r.Body = http.MaxBytesReader(w, r.Body, 80*1024)
			mr, e := r.MultipartReader()
			if e != nil {
				http.Error(w, "Нужен файл .conf", 400)
				return
			}
			tokenPart, e := mr.NextPart()
			if e != nil || tokenPart.FormName() != "csrf" || tokenPart.FileName() != "" {
				http.Error(w, "Откройте свежий мастер и повторите загрузку", 403)
				return
			}
			tokenBytes, e := io.ReadAll(io.LimitReader(tokenPart, 65))
			tokenPart.Close()
			authorized := e == nil && csrfMatches(string(tokenBytes), csrf)
			clear(tokenBytes)
			if !authorized {
				http.Error(w, "Откройте свежий мастер и повторите загрузку", 403)
				return
			}
			part, e := mr.NextPart()
			if e != nil || part.FormName() != "conf" || !strings.HasSuffix(strings.ToLower(part.FileName()), ".conf") {
				http.Error(w, "Выберите файл .conf", 400)
				return
			}
			data, e := io.ReadAll(io.LimitReader(part, 65537))
			part.Close()
			if e != nil || len(data) > 65536 {
				clear(data)
				http.Error(w, "Файл больше 64 КБ", 400)
				return
			}
			if extra, x := mr.NextPart(); x != io.EOF {
				if extra != nil {
					extra.Close()
				}
				clear(data)
				http.Error(w, "Загрузите только один файл", 400)
				return
			}
			s, e := a.importConfig(string(data))
			clear(data)
			if e != nil {
				d.Message = e.Error()
			} else {
				imported = true
				link = s
				d.Success = true
				d.Link = s
				d.Message = "Конфигурация принята. Для подтверждения связи нажмите проверку."
			}
		}
		w.Header().Set("Content-Type", "text/html; charset=utf-8")
		_ = wizardPage.Execute(w, d)
	})
}
func runWithState(in io.Reader, out io.Writer, a *appState) error {
	defer a.close()
	init, e := readFrame(in)
	if e != nil {
		return e
	}
	var p initParams
	if init.Method != "init" || json.Unmarshal(init.Params, &p) != nil || p.Api != 1 {
		return errors.New("unsupported protocol")
	}
	loaded := make(chan struct{})
	go func() { defer close(loaded); a.load() }()
	defer func() { <-loaded }()
	if e = writeFrame(out, map[string]any{"result": map[string]any{"api": 1, "tools": []any{}}}); e != nil {
		return e
	}
	for {
		r, e := readFrame(in)
		if e == io.EOF {
			return nil
		}
		if e != nil {
			return e
		}
		var result any
		switch r.Method {
		case "shutdown":
			return nil
		case "panel.action":
			var v struct{ Action, Step, Value string }
			if json.Unmarshal(r.Params, &v) != nil {
				result = map[string]any{"message": "Некорректный запрос"}
				break
			}
			msg := ""
			switch v.Action {
			case "setup-help":
				msg = "Нажмите «Загрузить .conf», откройте выданный локальный адрес в браузере, выберите файл. Мастер сам создаст пароль и проверит профиль."
			case "import":
				ips := privateIPv4()
				if len(ips) == 0 {
					msg = "Не найден локальный IPv4 адрес колонки"
				} else if len(ips) > 1 && v.Step == "" {
					choices := []map[string]string{}
					for _, ip := range ips {
						choices = append(choices, map[string]string{"label": ip, "value": ip})
					}
					result = map[string]any{"prompt": map[string]any{"step": "ip", "type": "select", "label": "Адрес колонки в домашней сети", "options": choices}}
				} else {
					ip := ips[0]
					if v.Step == "ip" {
						ip = v.Value
					}
					u, e := a.openWizard(ip)
					if e != nil {
						msg = e.Error()
					} else {
						msg = "Откройте в браузере своей домашней сети: " + u + " (5 минут). Выберите файл .conf."
					}
				}
			case "status":
				msg = a.status()
			case "check":
				msg = a.check()
			default:
				msg = "Неизвестное действие"
			}
			if result == nil {
				result = map[string]any{"message": msg}
			}
		case "command", "voice.command":
			var cmd string
			if json.Unmarshal(r.Params, &cmd) == nil && strings.TrimSpace(strings.ToLower(cmd)) == "статус впн" {
				result = a.status()
			}
		}
		if e = writeFrame(out, map[string]any{"result": result}); e != nil {
			return e
		}
	}
}
