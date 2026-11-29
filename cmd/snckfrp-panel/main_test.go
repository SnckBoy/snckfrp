package main

import (
	"encoding/json"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"strconv"
	"strings"
	"testing"
	"time"
)

func TestPBKDF2SHA256MatchesStandardVector(t *testing.T) {
	got := fmtHex(pbkdf2SHA256([]byte("password"), []byte("salt"), 1, 32))
	const want = "120fb6cffcf8b32c43e7225256c4f837a86548c92ccc35480805987cb70be17b"
	if got != want {
		t.Fatalf("PBKDF2 result = %s, want %s", got, want)
	}
}
func fmtHex(b []byte) string {
	const digits = "0123456789abcdef"
	out := make([]byte, len(b)*2)
	for i, v := range b {
		out[i*2] = digits[v>>4]
		out[i*2+1] = digits[v&15]
	}
	return string(out)
}

func TestNormalizeTunnelAssignsGloballyAvailableRemotePort(t *testing.T) {
	got, err := normalizeTunnel(Tunnel{Name: "ssh2", Type: "tcp", LocalIP: "127.0.0.1", LocalPort: 22}, []Tunnel{{Name: "ssh", Type: "tcp", RemotePort: 20000}})
	if err != nil {
		t.Fatal(err)
	}
	if got.RemotePort != 20001 {
		t.Fatalf("remote port = %d, want 20001", got.RemotePort)
	}
}
func TestNormalizeTunnelRejectsDuplicateRemotePort(t *testing.T) {
	_, err := normalizeTunnel(Tunnel{Name: "ssh2", Type: "tcp", LocalIP: "127.0.0.1", LocalPort: 22, RemotePort: 2222}, []Tunnel{{Name: "ssh", Type: "tcp", RemotePort: 2222}})
	if err == nil || !strings.Contains(err.Error(), "already assigned") {
		t.Fatalf("expected duplicate-port error, got %v", err)
	}
}
func TestNormalizeTunnelRejectsUnsafeName(t *testing.T) {
	_, err := normalizeTunnel(Tunnel{Name: "../../bad", Type: "tcp", LocalPort: 22}, nil)
	if err == nil {
		t.Fatal("expected unsafe name to be rejected")
	}
}
func TestNormalizeTunnelRejectsDuplicateDomain(t *testing.T) {
	_, err := normalizeTunnel(Tunnel{Name: "site2", Type: "https", LocalIP: "127.0.0.1", LocalPort: 443, Domain: "example.test"}, []Tunnel{{Name: "site", Type: "https", Domain: "EXAMPLE.TEST"}})
	if err == nil || !strings.Contains(err.Error(), "domain is already assigned") {
		t.Fatalf("expected duplicate-domain error, got %v", err)
	}
}
func TestRenderClientConfigUsesProfileTokenAndProfileScopedNames(t *testing.T) {
	got, err := renderClientConfig(Config{ServerAddr: "frp.example.test", ServerPort: 7000}, Profile{ID: "abc123", ServerPort: 7001, AuthToken: "profile-secret", Tunnels: []Tunnel{{Name: "ssh", Type: "tcp", LocalIP: "127.0.0.1", LocalPort: 22, RemotePort: 2222, Enabled: true}}})
	if err != nil {
		t.Fatal(err)
	}
	for _, want := range []string{`serverAddr = "frp.example.test"`, `serverPort = 7001`, `auth.method = "token"`, `auth.token = "profile-secret"`, `name = "ssh"`, `remotePort = 2222`} {
	if strings.Contains(got, "legacy-shared-secret") { t.Fatal("client config leaked the shared server token") }
		if !strings.Contains(got, want) {
			t.Errorf("config missing %q", want)
		}
	}
}
func TestRenderClientConfigOmitsDisabledTunnels(t *testing.T) {
	got, err := renderClientConfig(Config{ServerAddr: "frp.example.test", ServerPort: 7000}, Profile{ID: "profile", ServerPort: 7000, AuthToken: "profile-secret", Tunnels: []Tunnel{{Name: "off", Type: "tcp", LocalIP: "127.0.0.1", LocalPort: 80, RemotePort: 20000, Enabled: false}}})
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(got, "profile-off") {
		t.Fatal("disabled tunnel appeared in client config")
	}
}
func TestPasswordHashRoundTrip(t *testing.T) {
	h, err := passwordHash("correct horse battery staple")
	if err != nil {
		t.Fatal(err)
	}
	if !verifyPassword("correct horse battery staple", h) {
		t.Fatal("valid password did not verify")
	}
	if verifyPassword("wrong password", h) {
		t.Fatal("invalid password verified")
	}
}
func TestAPIRequiresCSRFForProfileCreation(t *testing.T) {
	hash, err := passwordHash("a-long-test-password")
	if err != nil {
		t.Fatal(err)
	}
	app := &App{cfg: Config{ServerAddr: "127.0.0.1", ServerPort: 7000, StateFile: t.TempDir() + "/state.json"}, state: State{Admin: Admin{Username: "admin", PasswordHash: hash}, Profiles: []Profile{}}, sessions: map[string]Session{}, loginAttempts: map[string][]time.Time{}}
	h := app.routes()
	login := httptest.NewRequest(http.MethodPost, "/api/login", strings.NewReader(`{"username":"admin","password":"a-long-test-password"}`))
	login.RemoteAddr = "127.0.0.1:12345"
	loginRec := httptest.NewRecorder()
	h.ServeHTTP(loginRec, login)
	if loginRec.Code != http.StatusOK {
		t.Fatalf("login status=%d body=%s", loginRec.Code, loginRec.Body.String())
	}
	var loginBody struct {
		CSRF string `json:"csrf"`
	}
	if err := json.Unmarshal(loginRec.Body.Bytes(), &loginBody); err != nil {
		t.Fatal(err)
	}
	cookie := loginRec.Result().Cookies()[0]
	withoutCSRF := httptest.NewRequest(http.MethodPost, "/api/profiles", strings.NewReader(`{"name":"desktop"}`))
	withoutCSRF.AddCookie(cookie)
	withoutCSRFRec := httptest.NewRecorder()
	h.ServeHTTP(withoutCSRFRec, withoutCSRF)
	if withoutCSRFRec.Code != http.StatusForbidden {
		t.Fatalf("without CSRF status=%d, want 403", withoutCSRFRec.Code)
	}
	withCSRF := httptest.NewRequest(http.MethodPost, "/api/profiles", strings.NewReader(`{"name":"desktop"}`))
	withCSRF.AddCookie(cookie)
	withCSRF.Header.Set("X-CSRF-Token", loginBody.CSRF)
	withCSRFRec := httptest.NewRecorder()
	h.ServeHTTP(withCSRFRec, withCSRF)
	if withCSRFRec.Code != http.StatusCreated {
		t.Fatalf("with CSRF status=%d body=%s", withCSRFRec.Code, withCSRFRec.Body.String())
	}
}

func TestDefaultProfileFromEnvCreatesWindowsTCP2080Config(t *testing.T) {
	t.Setenv("SNCKFRP_DEFAULT_CLIENT_NAME", "Windows PC")
	t.Setenv("SNCKFRP_DEFAULT_TUNNEL_NAME", "windows-2080")
	t.Setenv("SNCKFRP_DEFAULT_TUNNEL_TYPE", "tcp")
	t.Setenv("SNCKFRP_DEFAULT_LOCAL_PORT", "2080")
	t.Setenv("SNCKFRP_DEFAULT_REMOTE_PORT", "2080")

	profile, err := defaultProfileFromEnv()
	if err != nil {
		t.Fatal(err)
	}
	if profile == nil || profile.Name != "Windows PC" || len(profile.Tunnels) != 1 {
		t.Fatalf("unexpected default profile: %#v", profile)
	}
	tunnel := profile.Tunnels[0]
	if tunnel.Type != "tcp" || tunnel.LocalIP != "127.0.0.1" || tunnel.LocalPort != 2080 || tunnel.RemotePort != 2080 || !tunnel.Enabled {
		t.Fatalf("unexpected default tunnel: %#v", tunnel)
	}
	profile.ServerPort = 8670
	profile.AuthToken = "profile-test-token"
	config, err := renderClientConfig(Config{ServerAddr: "108.165.233.169", ServerPort: 8670}, *profile)
	if err != nil {
		t.Fatal(err)
	}
	for _, want := range []string{
		`serverAddr = "108.165.233.169"`,
		"serverPort = 8670",
		`name = "windows-2080"`,
		"localPort = 2080",
		"remotePort = 2080",
		`auth.token = "profile-test-token"`,
	} {
		if !strings.Contains(config, want) {
			t.Errorf("generated config missing %q", want)
		}
	}
}

func TestDefaultProfileFromEnvRejectsInvalidPort(t *testing.T) {
	t.Setenv("SNCKFRP_DEFAULT_CLIENT_NAME", "Windows PC")
	t.Setenv("SNCKFRP_DEFAULT_LOCAL_PORT", "70000")
	if _, err := defaultProfileFromEnv(); err == nil {
		t.Fatal("expected invalid local port to be rejected")
	}
}


func TestRenderClientConfigUsesProfileSpecificAuthAndControlPort(t *testing.T) {
	profile := Profile{
		ID: "friend", ServerPort: 8671, AuthToken: "profile-secret",
		Tunnels: []Tunnel{{Name: "friend-tcp", Type: "tcp", LocalIP: "127.0.0.1", LocalPort: 2080, RemotePort: 2080, Enabled: true}},
	}
	got, err := renderClientConfig(Config{ServerAddr: "3.26.202.55", ServerPort: 8670}, profile)
	if err != nil {
		t.Fatal(err)
	}
	for _, want := range []string{
		`serverAddr = "3.26.202.55"`,
		"serverPort = 8671",
		`auth.method = "token"`,
		`auth.token = "profile-secret"`,
		`name = "friend-tcp"`,
		"remotePort = 2080",
	} {
		if !strings.Contains(got, want) {
			t.Errorf("profile config missing %q: %s", want, got)
		}
	}
	if strings.Contains(got, "legacy-shared-secret") {
		t.Fatal("client config leaked the legacy shared server token")
	}
}

func TestProfileServerConfigUsesOnlyItsOwnToken(t *testing.T) {
	profile := Profile{ID: "friend", ServerPort: 8671, DashboardPort: 7671, HTTPPort: 8081, HTTPSPort: 8443, AuthToken: "profile-secret", DashboardUser: "snck-friend", DashboardPassword: "dashboard-secret"}
	got, err := renderProfileServerConfig(profile, 7671)
	if err != nil {
		t.Fatal(err)
	}
	for _, want := range []string{
		"bindPort = 8671",
		`auth.method = "token"`,
		`auth.token = "profile-secret"`,
		"webServer.addr = \"127.0.0.1\"",
		"webServer.port = 7671",
	} {
		if !strings.Contains(got, want) {
			t.Errorf("profile server config missing %q: %s", want, got)
		}
	}
	if strings.Contains(got, "legacy-shared-secret") {
		t.Fatal("profile server config used a shared token")
	}
}


func TestAssignProfileRuntimeCreatesIndependentTokensAndPorts(t *testing.T) {
	app := &App{cfg: Config{ServerPort: 8670, Listen: "0.0.0.0:8080"}}
	first := Profile{ID: "first"}
	if err := app.assignProfileRuntime(&first, nil); err != nil {
		t.Fatal(err)
	}
	second := Profile{ID: "second"}
	if err := app.assignProfileRuntime(&second, []Profile{first}); err != nil {
		t.Fatal(err)
	}
	if first.AuthToken == "" || second.AuthToken == "" || first.AuthToken == second.AuthToken {
		t.Fatal("profiles must receive distinct non-empty authentication tokens")
	}
	if first.ServerPort != 8670 || second.ServerPort == first.ServerPort {
		t.Fatalf("profile control ports are not unique: first=%d second=%d", first.ServerPort, second.ServerPort)
	}
	ports := []int{first.DashboardPort, first.HTTPPort, first.HTTPSPort, second.DashboardPort, second.HTTPPort, second.HTTPSPort}
	seen := map[int]bool{first.ServerPort: true, second.ServerPort: true, 8080: true}
	for _, port := range ports {
		if port < 1 || seen[port] {
			t.Fatalf("profile listener port %d is invalid or duplicated", port)
		}
		seen[port] = true
	}
}

func TestProfileOnlineReadsAuthenticatedClientList(t *testing.T) {
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		user, password, ok := r.BasicAuth()
		if !ok || user != "dashboard-user" || password != "dashboard-password" {
			http.Error(w, "unauthorized", http.StatusUnauthorized)
			return
		}
		_, _ = w.Write([]byte(`[{"online":true}]`))
	}))
	defer server.Close()
	_, portText, err := net.SplitHostPort(strings.TrimPrefix(server.URL, "http://"))
	if err != nil {
		t.Fatal(err)
	}
	port, err := strconv.Atoi(portText)
	if err != nil {
		t.Fatal(err)
	}
	app := &App{servers: map[string]*managedFRPServer{"profile": {} }}
	profile := Profile{ID: "profile", DashboardPort: port, DashboardUser: "dashboard-user", DashboardPassword: "dashboard-password"}
	if !app.profileOnline(profile) {
		t.Fatal("online client returned by the FRP API was not detected")
	}
}


func TestValidateProfileTunnelPortsRejectsReservedListenerPort(t *testing.T) {
	app := &App{
		cfg: Config{Listen: "0.0.0.0:8080"},
		state: State{Profiles: []Profile{{
			ID: "profile", ServerPort: 8670, DashboardPort: 7500,
			HTTPPort: 8081, HTTPSPort: 8443,
		}}},
	}
	profile := app.state.Profiles[0]
	profile.Tunnels = []Tunnel{{Name: "bad", Type: "tcp", LocalIP: "127.0.0.1", LocalPort: 22, RemotePort: 8670, Enabled: true}}
	if err := app.validateProfileTunnelPorts(profile); err == nil || !strings.Contains(err.Error(), "reserved") {
		t.Fatalf("expected reserved-listener collision error, got %v", err)
	}
}

func TestValidateProfileTunnelPortsAllowsSeparateRemotePort(t *testing.T) {
	app := &App{
		cfg: Config{Listen: "0.0.0.0:8080"},
		state: State{Profiles: []Profile{{
			ID: "profile", ServerPort: 8670, DashboardPort: 7500,
			HTTPPort: 8081, HTTPSPort: 8443,
		}}},
	}
	profile := app.state.Profiles[0]
	profile.Tunnels = []Tunnel{{Name: "good", Type: "tcp", LocalIP: "127.0.0.1", LocalPort: 22, RemotePort: 2080, Enabled: true}}
	if err := app.validateProfileTunnelPorts(profile); err != nil {
		t.Fatalf("unexpected reserved-port error: %v", err)
	}
}


func TestLoadStateMigratesLegacyProfilesToIndependentRuntime(t *testing.T) {
	statePath := t.TempDir() + "/state.json"
	legacy := State{
		Admin: Admin{Username: "admin"},
		Profiles: []Profile{
			{ID: "legacy-one", Name: "PC one", Key: "bootstrap-one", Tunnels: []Tunnel{}},
			{ID: "legacy-two", Name: "PC two", Key: "bootstrap-two", Tunnels: []Tunnel{}},
		},
	}
	data, err := json.Marshal(legacy)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(statePath, data, 0600); err != nil {
		t.Fatal(err)
	}
	app := &App{cfg: Config{Listen: "0.0.0.0:8080", ServerPort: 7000, StateFile: statePath}}
	if err := app.loadState(); err != nil {
		t.Fatal(err)
	}
	first, second := app.state.Profiles[0], app.state.Profiles[1]
	if first.AuthToken == "" || second.AuthToken == "" || first.AuthToken == second.AuthToken {
		t.Fatal("legacy profiles were not migrated to independent tokens")
	}
	if first.ServerPort == second.ServerPort || first.DashboardPort == second.DashboardPort {
		t.Fatal("legacy profiles were not assigned unique server and dashboard ports")
	}
	if first.HTTPPort == second.HTTPPort || first.HTTPSPort == second.HTTPSPort {
		t.Fatal("legacy profiles were not assigned unique vhost ports")
	}
}
