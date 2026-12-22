package collect

import (
	"reflect"
	"testing"

	"github.com/swiftmade/spar-agent/internal/report"
)

func TestParseNet(t *testing.T) {
	tcp := `  sl  local_address rem_address   st tx_queue rx_queue tr tm->when retrnsmt   uid  timeout inode
   0: 00000000:0016 00000000:0000 0A 00000000:00000000 00:00000000 00000000     0        0 1001 1 0000000000000000 100 0 0 10 0
   1: 0100007F:0CEA 00000000:0000 0A 00000000:00000000 00:00000000 00000000   999        0 1002 1 0000000000000000 100 0 0 10 0
   2: 0F02000A:0016 0202000A:D2C4 01 00000000:00000000 02:000A4F3B 00000000     0        0 1003 2 0000000000000000 20 4 30 10 -1`
	got := parseNet("tcp", tcp)
	want := []socket{
		{report.Listener{Proto: "tcp", Address: "0.0.0.0", Port: 22}, "1001"},
		{report.Listener{Proto: "tcp", Address: "127.0.0.1", Port: 3306}, "1002"},
	}
	if !reflect.DeepEqual(got, want) {
		t.Fatalf("got %+v", got)
	}
	tcp6 := `  sl  local_address                         remote_address                        st tx_queue rx_queue tr tm->when retrnsmt   uid  timeout inode
   0: 00000000000000000000000000000000:0050 00000000000000000000000000000000:0000 0A 00000000:00000000 00:00000000 00000000     0        0 2001 1 0000000000000000 100 0 0 10 0
   1: 00000000000000000000000001000000:1F90 00000000000000000000000000000000:0000 0A 00000000:00000000 00:00000000 00000000     0        0 2002 1 0000000000000000 100 0 0 10 0`
	got6 := parseNet("tcp6", tcp6)
	if got6[0].Address != "::" || got6[0].Port != 80 || got6[1].Address != "::1" || got6[1].Port != 8080 {
		t.Fatalf("got %+v", got6)
	}
	udp := `  sl  local_address rem_address   st tx_queue rx_queue tr tm->when retrnsmt   uid  timeout inode ref pointer drops
  1: 3500007F:0035 00000000:0000 07 00000000:00000000 00:00000000 00000000   101        0 3001 2 0000000000000000 0
  2: 0F02000A:9C40 08080808:0035 01 00000000:00000000 00:00000000 00000000     0        0 3002 2 0000000000000000 0`
	gotU := parseNet("udp", udp)
	if len(gotU) != 1 || gotU[0].Address != "127.0.0.53" || gotU[0].Port != 53 {
		t.Fatalf("got %+v", gotU)
	}
}

func TestParseNginx(t *testing.T) {
	conf := `# configuration file /etc/nginx/nginx.conf:
http {
    server {
        listen 80 default_server;
        server_name _;
        return 444;
    }
    server {
        listen 443 ssl http2; # main site
        server_name shop.example.com www.shop.example.com;
        root /var/www/shop/public;
        location ~ \.php$ {
            fastcgi_pass unix:/run/php/php8.1-fpm-shop.sock;
        }
    }
    server {
        listen 443 ssl;
        server_name api.example.com;
        location / { proxy_pass http://127.0.0.1:3000; }
    }
}`
	got := parseNginx(conf)
	want := []report.Site{
		{Server: "nginx", Names: []string{"shop.example.com", "www.shop.example.com"}, Listen: []string{"443 ssl http2"}, Root: "/var/www/shop/public", Upstream: "unix:/run/php/php8.1-fpm-shop.sock"},
		{Server: "nginx", Names: []string{"api.example.com"}, Listen: []string{"443 ssl"}, Upstream: "http://127.0.0.1:3000"},
	}
	if !reflect.DeepEqual(got, want) {
		t.Fatalf("got %+v", got)
	}
}

func TestParseApache(t *testing.T) {
	out := `VirtualHost configuration:
*:443                  is a NameVirtualHost
         default server blog.example.com (/etc/apache2/sites-enabled/blog-ssl.conf:2)
         port 443 namevhost blog.example.com (/etc/apache2/sites-enabled/blog-ssl.conf:2)
                 alias www.blog.example.com
*:80                   docs.example.com (/etc/apache2/sites-enabled/docs.conf:1)
ServerRoot: "/etc/apache2"`
	got := parseApache(out)
	want := []report.Site{
		{Server: "apache", Names: []string{"blog.example.com", "www.blog.example.com"}, Listen: []string{"443"}},
		{Server: "apache", Names: []string{"docs.example.com"}, Listen: []string{"80"}},
	}
	if !reflect.DeepEqual(got, want) {
		t.Fatalf("got %+v", got)
	}
}

func TestParseSSHD(t *testing.T) {
	got := parseSSHD("port 22\npermitrootlogin without-password\npasswordauthentication yes\nbanner none\nPubkeyAuthentication yes\n")
	want := map[string]string{"port": "22", "permitrootlogin": "without-password", "passwordauthentication": "yes", "pubkeyauthentication": "yes"}
	if !reflect.DeepEqual(got, want) {
		t.Fatalf("got %v", got)
	}
}

func TestOSReleaseAndVersions(t *testing.T) {
	o := parseOSRelease("NAME=\"Ubuntu\"\nVERSION_ID=\"20.04\"\nID=ubuntu\nID_LIKE=debian\nPRETTY_NAME=\"Ubuntu 20.04.6 LTS\"\n")
	if o != (report.OS{ID: "ubuntu", IDLike: "debian", VersionID: "20.04", PrettyName: "Ubuntu 20.04.6 LTS"}) {
		t.Fatalf("got %+v", o)
	}
	if compareVersions("5.15.0-101-generic", "5.15.0-91-generic") <= 0 || compareVersions("6.1.0", "5.15.0") <= 0 {
		t.Fatal("kernel versions compare as text")
	}
}
