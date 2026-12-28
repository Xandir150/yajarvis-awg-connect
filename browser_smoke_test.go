//go:build browsersmoke

// SPDX-License-Identifier: GPL-3.0-or-later
package main

import (
 "net/http"
 "net/http/httptest"
 "os/exec"
 "strings"
 "testing"
)

func TestBrowserSmokeRealForm(t *testing.T) {
 f:=&fakeWizard{};s:=httptest.NewUnstartedServer(nil);host:=s.Listener.Addr().String();origin:="http://"+host;path:="/browser-test/";token:=strings.Repeat("d",64);h:=newWizardHandler(f,host,origin,path,token);var seen []string
 s.Config.Handler=http.HandlerFunc(func(w http.ResponseWriter,r *http.Request){if r.Method=="POST"{seen=append(seen,r.Header.Get("Origin"))};h.ServeHTTP(w,r)})
 s.Start();defer s.Close()
 py:=`from playwright.sync_api import sync_playwright
import sys
with sync_playwright() as p:
  browser=p.chromium.launch(executable_path='/usr/bin/chromium',headless=True)
  page=browser.new_page()
  page.goto(sys.argv[1])
  page.locator('#conf').set_input_files({'name':'test.conf','mimeType':'text/plain','buffer':b'SYNTHETIC TEST ONLY'})
  page.get_by_role('button',name='Подключить').click()
  page.get_by_text('Профиль сохранён',exact=True).wait_for(timeout=5000)
  page.get_by_role('button',name='Проверить VPN').click()
  page.get_by_text('VPN подтверждён: тестовый ответ',exact=True).wait_for(timeout=5000)
  browser.close()
`
 cmd:=exec.Command("python","-c",py,origin+path);if out,err:=cmd.CombinedOutput();err!=nil{t.Fatalf("browser smoke: %v %s",err,string(out))}
 if f.file!="SYNTHETIC TEST ONLY"||f.checks!=1||len(seen)!=2{t.Fatalf("unexpected result or no actual form POST")};t.Logf("Actual Chromium POST Origin headers = %q",seen)
}
