export interface SampleDataset {
  id: string;
  name: string;
  description: string;
  sourceName: string;
  content: string;
}

function isoOffset(minutesAgo: number, secondsOffset = 0): string {
  const ms = Date.now() - minutesAgo * 60_000 + secondsOffset * 1000;
  return new Date(ms).toISOString();
}

function clfOffset(minutesAgo: number, secondsOffset = 0): string {
  const d = new Date(Date.now() - minutesAgo * 60_000 + secondsOffset * 1000);
  const months = ['Jan', 'Feb', 'Mar', 'Apr', 'May', 'Jun', 'Jul', 'Aug', 'Sep', 'Oct', 'Nov', 'Dec'];
  const day = String(d.getUTCDate()).padStart(2, '0');
  const mon = months[d.getUTCMonth()];
  const yr = d.getUTCFullYear();
  const hh = String(d.getUTCHours()).padStart(2, '0');
  const mm = String(d.getUTCMinutes()).padStart(2, '0');
  const ss = String(d.getUTCSeconds()).padStart(2, '0');
  return `${day}/${mon}/${yr}:${hh}:${mm}:${ss} +0000`;
}

export function getSampleDatasets(): SampleDataset[] {
  const sshLines: string[] = [
    `${isoOffset(42)} prod-web-01 sshd[1420]: Accepted publickey for opsadmin from 192.168.1.15 port 54120 ssh2`,
    `${isoOffset(38)} prod-web-01 sshd[1502]: Invalid user admin from 185.220.101.44 port 41102`,
    `${isoOffset(38, 4)} prod-web-01 sshd[1503]: Failed password for invalid user admin from 185.220.101.44 port 41104 ssh2`,
    `${isoOffset(38, 8)} prod-web-01 sshd[1504]: Failed password for root from 185.220.101.44 port 41106 ssh2`,
    `${isoOffset(38, 12)} prod-web-01 sshd[1505]: Failed password for invalid user postgres from 185.220.101.44 port 41108 ssh2`,
    `${isoOffset(38, 16)} prod-web-01 sshd[1506]: Failed password for invalid user ubuntu from 185.220.101.44 port 41110 ssh2`,
    `${isoOffset(37, 2)} prod-web-01 sshd[1510]: Failed password for deploy from 185.220.101.44 port 41114 ssh2`,
    `${isoOffset(37, 6)} prod-web-01 sshd[1511]: Failed password for deploy from 185.220.101.44 port 41116 ssh2`,
    `${isoOffset(37, 10)} prod-web-01 sshd[1512]: Failed password for deploy from 185.220.101.44 port 41118 ssh2`,
    `${isoOffset(36, 45)} prod-web-01 sshd[1520]: Accepted password for deploy from 185.220.101.44 port 41122 ssh2`,
    `${isoOffset(30)} prod-web-01 sshd[1601]: Accepted password for root from 91.214.124.88 port 50211 ssh2`,
    `${isoOffset(25, 1)} prod-web-01 kernel: [UFW BLOCK] IN=eth0 OUT= SRC=45.155.205.91 DST=10.0.1.10 PROTO=TCP SPT=51234 DPT=22`,
    `${isoOffset(25, 3)} prod-web-01 kernel: [UFW BLOCK] IN=eth0 OUT= SRC=45.155.205.91 DST=10.0.1.10 PROTO=TCP SPT=51235 DPT=23`,
    `${isoOffset(25, 5)} prod-web-01 kernel: [UFW BLOCK] IN=eth0 OUT= SRC=45.155.205.91 DST=10.0.1.10 PROTO=TCP SPT=51236 DPT=3389`,
    `${isoOffset(25, 7)} prod-web-01 kernel: [UFW BLOCK] IN=eth0 OUT= SRC=45.155.205.91 DST=10.0.1.10 PROTO=TCP SPT=51237 DPT=5432`,
    `${isoOffset(25, 9)} prod-web-01 kernel: [UFW BLOCK] IN=eth0 OUT= SRC=45.155.205.91 DST=10.0.1.10 PROTO=TCP SPT=51238 DPT=8080`,
    `${isoOffset(25, 11)} prod-web-01 kernel: [UFW BLOCK] IN=eth0 OUT= SRC=45.155.205.91 DST=10.0.1.10 PROTO=TCP SPT=51239 DPT=6379`
  ];

  const nginxLines: string[] = [
    `10.0.0.52 - - [${clfOffset(35)}] "GET /api/health HTTP/1.1" 200 48 "-" "kube-probe/1.30"`,
    `203.0.113.10 - - [${clfOffset(34)}] "GET /dashboard HTTP/1.1" 200 4210 "-" "Mozilla/5.0"`,
    `103.145.22.19 - - [${clfOffset(28, 0)}] "GET /api/products?id=1'%20OR%201=1-- HTTP/1.1" 500 512 "-" "sqlmap/1.8"`,
    `103.145.22.19 - - [${clfOffset(28, 5)}] "GET /api/products?id=1%20UNION%20SELECT%20username,password%20FROM%20users HTTP/1.1" 200 1824 "-" "sqlmap/1.8"`,
    `198.51.100.77 - - [${clfOffset(22, 0)}] "GET /search?q=<script>document.cookie</script> HTTP/1.1" 400 220 "-" "Mozilla/5.0"`,
    `198.51.100.77 - - [${clfOffset(22, 12)}] "POST /api/tools/ping?host=127.0.0.1;cat%20/etc/passwd HTTP/1.1" 500 310 "-" "curl/8.4.0"`,
    `179.43.168.11 - - [${clfOffset(18, 0)}] "GET /../../../etc/passwd HTTP/1.1" 403 192 "-" "nuclei/3.2"`,
    `179.43.168.11 - - [${clfOffset(18, 4)}] "GET /.env HTTP/1.1" 200 940 "-" "nuclei/3.2"`,
    `194.26.135.72 - - [${clfOffset(12, 1)}] "GET /admin HTTP/1.1" 404 162 "-" "gobuster/3.6"`,
    `194.26.135.72 - - [${clfOffset(12, 2)}] "GET /wp-login.php HTTP/1.1" 404 162 "-" "gobuster/3.6"`,
    `194.26.135.72 - - [${clfOffset(12, 3)}] "GET /phpmyadmin HTTP/1.1" 404 162 "-" "gobuster/3.6"`,
    `194.26.135.72 - - [${clfOffset(12, 4)}] "GET /backup.zip HTTP/1.1" 404 162 "-" "gobuster/3.6"`,
    `194.26.135.72 - - [${clfOffset(12, 5)}] "GET /.git/config HTTP/1.1" 403 162 "-" "gobuster/3.6"`,
    `194.26.135.72 - - [${clfOffset(12, 6)}] "GET /server-status HTTP/1.1" 403 162 "-" "gobuster/3.6"`,
    `194.26.135.72 - - [${clfOffset(12, 7)}] "GET /api/v1/debug HTTP/1.1" 404 162 "-" "gobuster/3.6"`,
    `194.26.135.72 - - [${clfOffset(12, 8)}] "GET /config.bak HTTP/1.1" 404 162 "-" "gobuster/3.6"`,
    `194.26.135.72 - - [${clfOffset(12, 9)}] "GET /actuator/env HTTP/1.1" 404 162 "-" "gobuster/3.6"`
  ];

  const jsonLines: string[] = [
    JSON.stringify({ timestamp: isoOffset(15, 0), EventID: 4624, IpAddress: '192.168.1.50', TargetUserName: 'svc_backup', action: 'Logon success' }),
    JSON.stringify({ timestamp: isoOffset(8, 1), EventID: 4625, IpAddress: '45.95.147.200', TargetUserName: 'Administrator', action: 'Failed logon attempt' }),
    JSON.stringify({ timestamp: isoOffset(8, 3), EventID: 4625, IpAddress: '45.95.147.200', TargetUserName: 'Administrator', action: 'Failed logon attempt' }),
    JSON.stringify({ timestamp: isoOffset(8, 5), EventID: 4625, IpAddress: '45.95.147.200', TargetUserName: 'Administrator', action: 'Failed logon attempt' }),
    JSON.stringify({ timestamp: isoOffset(8, 7), EventID: 4625, IpAddress: '45.95.147.200', TargetUserName: 'Administrator', action: 'Failed logon attempt' }),
    JSON.stringify({ timestamp: isoOffset(8, 9), EventID: 4625, IpAddress: '45.95.147.200', TargetUserName: 'Administrator', action: 'Failed logon attempt' }),
    JSON.stringify({ timestamp: isoOffset(8, 11), EventID: 4625, IpAddress: '45.95.147.200', TargetUserName: 'Administrator', action: 'Failed logon attempt' })
  ];

  return [
    {
      id: 'combined-incident',
      name: 'Full Multi-Vector Incident (SSH + Nginx + Windows JSON)',
      description: 'Simulates SSH brute-force compromise, UFW port scan, SQLi/XSS/LFI/RCE web attacks, Gobuster recon, and Windows 4625 brute force.',
      sourceName: 'incident-bundle.log',
      content: [...sshLines, ...nginxLines, ...jsonLines].join('\n')
    },
    {
      id: 'ssh-bruteforce',
      name: 'Linux SSH Auth & Firewall Logs',
      description: 'Focused auth.log & UFW dataset with brute-force, password spraying, and post-brute-force compromise.',
      sourceName: 'var-log-auth.log',
      content: sshLines.join('\n')
    },
    {
      id: 'web-attacks',
      name: 'Nginx Access Logs (OWASP Top 10 Probes)',
      description: 'HTTP Combined Log Format with SQLi, XSS, LFI (.env 200 leak), Command Injection, and directory scanning.',
      sourceName: 'nginx-access.log',
      content: nginxLines.join('\n')
    }
  ];
}
