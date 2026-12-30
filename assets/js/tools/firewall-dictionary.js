/* Firewall dictionary: plain-English meaning of FortiGate and Palo Alto log fields and values.
   Field order for Palo Alto comes from the PAN-OS "Syslog Field Descriptions" pages.
   To add a field: one line, "name | Label | Meaning". To add values: the V maps below. */
(function (root) {
  const table = s => { const o = {}; s.trim().split('\n').forEach(l => { const [k, label, text] = l.split('|').map(x => x.trim()); if (k) o[k] = { label, text }; }); return o; };
  const map = s => { const o = {}; s.trim().split('\n').forEach(l => { const i = l.indexOf('|'); if (i > 0) o[l.slice(0, i).trim()] = l.slice(i + 1).trim(); }); return o; };

  // ---------- Shared ----------
  const PROTO = { 0: 'HOPOPT', 1: 'ICMP (ping and network messages)', 2: 'IGMP (multicast)', 4: 'IP-in-IP tunnel', 6: 'TCP', 17: 'UDP', 41: 'IPv6 tunnel', 47: 'GRE tunnel', 50: 'ESP (IPsec VPN)', 51: 'AH (IPsec VPN)', 58: 'ICMPv6', 89: 'OSPF (routing)', 112: 'VRRP (failover)', 132: 'SCTP' };
  const PORTS = {
    20: ['FTP data', 'file transfer'], 21: ['FTP', 'file transfer, not encrypted'], 22: ['SSH', 'remote command line and file copy'], 23: ['Telnet', 'remote command line, not encrypted'],
    25: ['SMTP', 'sending email between servers'], 53: ['DNS', 'turning names into IP addresses'], 67: ['DHCP', 'giving out IP addresses'], 68: ['DHCP', 'giving out IP addresses'], 69: ['TFTP', 'simple file transfer, no login'],
    80: ['HTTP', 'web, not encrypted'], 88: ['Kerberos', 'Windows domain login'], 110: ['POP3', 'reading email'], 123: ['NTP', 'time sync'], 135: ['MS-RPC', 'Windows remote calls'], 137: ['NetBIOS', 'old Windows names'], 138: ['NetBIOS', 'old Windows messages'], 139: ['NetBIOS/SMB', 'old Windows file sharing'],
    143: ['IMAP', 'reading email'], 161: ['SNMP', 'device monitoring'], 162: ['SNMP trap', 'device alerts'], 389: ['LDAP', 'directory lookups, such as Active Directory'], 443: ['HTTPS', 'encrypted web'], 445: ['SMB', 'Windows file sharing'], 465: ['SMTPS', 'sending email, encrypted'],
    500: ['IKE', 'IPsec VPN setup'], 514: ['Syslog', 'log forwarding'], 587: ['SMTP submission', 'sending email from a client'], 636: ['LDAPS', 'encrypted directory lookups'], 993: ['IMAPS', 'reading email, encrypted'], 995: ['POP3S', 'reading email, encrypted'],
    1194: ['OpenVPN', 'VPN'], 1433: ['MS SQL', 'Microsoft database'], 1521: ['Oracle', 'Oracle database'], 1723: ['PPTP', 'old VPN'], 3128: ['Proxy', 'web proxy'], 3268: ['Global Catalog', 'Active Directory search'], 3306: ['MySQL', 'database'], 3389: ['RDP', 'Windows remote desktop'],
    4500: ['IPsec NAT-T', 'IPsec VPN through NAT'], 5060: ['SIP', 'voice calls'], 5432: ['PostgreSQL', 'database'], 5900: ['VNC', 'remote desktop'], 5985: ['WinRM', 'Windows remote management'], 5986: ['WinRM', 'Windows remote management, encrypted'], 6379: ['Redis', 'database'], 8080: ['HTTP alternate', 'web or proxy'], 8443: ['HTTPS alternate', 'encrypted web'], 9200: ['Elasticsearch', 'database'], 27017: ['MongoDB', 'database']
  };
  const SYSLOG = ['Emergency', 'Alert', 'Critical', 'Error', 'Warning', 'Notice', 'Informational', 'Debug'];

  // ---------- FortiGate ----------
  const FORTI = table(`
date | Date | Day the event happened, on the firewall's clock.
time | Time | Time the event happened, on the firewall's clock.
eventtime | Exact time | Same moment as an epoch number, usually in nanoseconds. Best field for ordering events precisely.
itime | Received time | When the log collector received the event.
tz | Time zone | Time zone of the firewall. Check it before comparing with other logs.
devname | Firewall name | Name of the FortiGate that wrote the log.
devid | Firewall serial | Serial number of the FortiGate.
logid | Log ID | Number of the exact message. The last 6 digits are the message ID you can search in Fortinet's log reference.
logdesc | Event name | Fortinet's short name for this event.
type | Log family | Main family of the log: traffic, utm (security profiles) or event (the firewall itself).
subtype | Log category | More precise category inside the family.
eventtype | Event type | Exact event inside the category.
level | Log level | How important the log is for the device. It is not the danger of the traffic.
vd | Virtual firewall (VDOM) | A FortiGate can be split into several virtual firewalls. "root" is the default one.
vrf | Routing table | Which separate routing table handled the traffic.
srcip | Source IP | Who started the connection.
srcport | Source port | Temporary port picked by the client. It normally changes on every connection, so it rarely matters.
srcname | Source name | Hostname of the source, if known.
srcintf | Source interface | Firewall port or VLAN where the traffic came in.
srcintfrole | Source side | Role given to that interface: lan, wan, dmz or undefined.
srccountry | Source country | Country of the source IP. "Reserved" means a private or special address, so there is no country.
srcregion | Source region | Region of the source IP.
srccity | Source city | City of the source IP. Often approximate.
srcuuid | Source object ID | Internal ID of the address object that matched the source.
srcinetsvc | Source internet service | Known internet service that owns the source IP, from Fortinet's database.
srcreputation | Source reputation | Fortinet's trust score for the source IP, 1 (malicious) to 5 (safe).
srcdomain | Source domain | Domain of the source, if known.
srcmac | Source MAC | Hardware address of the source, as seen by the firewall. Behind a router, it is the router's MAC.
mastersrcmac | Source main MAC | Main hardware address when the device has several network cards.
srcserver | Source is a server | 1 if the source was detected as a server, 0 if not.
srchwvendor | Source maker | Hardware maker, guessed from the MAC address. It may be a switch or router in between, not the real machine.
srchwversion | Source hardware model | Hardware model of the source, if detected.
srcfamily | Source device family | Device family of the source, if detected.
srcswversion | Source software version | Software version of the source, if detected.
srcthreatfeed | Source threat feed | Threat list that contains the source IP. Treat a value here as a strong clue.
srcssid | Wi-Fi name | Wi-Fi network the source is connected to.
dstip | Destination IP | Who received the connection.
dstport | Destination port | The service being contacted. This is the port that matters for the analysis.
dstname | Destination name | Hostname of the destination, if known.
dstintf | Destination interface | Firewall port or VLAN where the traffic went out.
dstintfrole | Destination side | Role given to that interface: lan, wan, dmz or undefined.
dstcountry | Destination country | Country of the destination IP. "Reserved" means a private or special address.
dstregion | Destination region | Region of the destination IP, for example a cloud region.
dstcity | Destination city | City of the destination IP. Often approximate.
dstuuid | Destination object ID | Internal ID of the address object that matched the destination.
dstinetsvc | Destination internet service | Known internet service that owns the destination IP, such as Microsoft or Google.
dstreputation | Destination reputation | Fortinet's trust score for the destination IP, 1 (malicious) to 5 (safe).
dstowner | Destination owner | Organisation that owns the destination IP.
dstmac | Destination MAC | Hardware address of the destination, as seen by the firewall.
masterdstmac | Destination main MAC | Main hardware address when the device has several network cards.
dstserver | Destination is a server | 1 if the destination was detected as a server, 0 if not.
dstdevtype | Destination device type | Type of device, if detected.
dstdevcategory | Destination device category | Category of device, if detected.
dstosname | Destination system | Operating system of the destination, if detected.
dstosversion | Destination system version | Version of that operating system.
dsthwvendor | Destination maker | Hardware maker, guessed from the MAC address.
dsthwversion | Destination hardware model | Hardware model, if detected.
dstfamily | Destination device family | Device family, if detected.
dstswversion | Destination software version | Software version, if detected.
dstthreatfeed | Destination threat feed | Threat list that contains the destination IP. Treat a value here as a strong clue.
dstuser | Destination user | User linked to the destination.
dstauthserver | Destination login server | Server that identified the destination user.
dstssid | Destination Wi-Fi name | Wi-Fi network of the destination.
devtype | Source device type | Type of device, if detected.
devcategory | Source device category | Category of device, if detected.
osname | Source system | Operating system of the source, if detected.
osversion | Source system version | Version of that operating system.
sessionid | Session number | Number of this connection on the firewall. Use it to group logs of the same connection.
proto | Protocol | Network protocol number.
action | Action | What happened to the connection or the threat.
policyid | Rule number | Firewall rule that matched. 0 usually means no rule allowed it (implicit deny) or traffic for the firewall itself.
policytype | Rule type | Type of rule that matched.
policyname | Rule name | Name of the firewall rule that matched. Someone wrote it, so it may not describe the real traffic.
policymode | Rule mode | Whether the rule is in learning or normal mode.
poluuid | Rule ID | Permanent internal ID of the rule. It stays the same if the rule is renamed.
service | Service | Service name matched by the firewall, usually from the port.
trandisp | Address translation | Whether the firewall changed the IP addresses (NAT).
transip | Translated IP | The address the other side sees, after NAT.
transport | Translated port | The port after NAT.
tranip | Translated destination IP | The real internal destination after destination NAT.
tranport | Translated destination port | The real internal port after destination NAT.
centralnatid | Central NAT rule | Number of the central NAT rule used.
appid | Application ID | Fortinet's number for the detected application.
app | Application | Application recognised by looking at the traffic, not just the port.
appcat | Application category | Family of the application. "unscanned" means application control did not check this session.
apprisk | Application risk | General risk Fortinet gives to this application. It is not a verdict on this connection.
applist | Application profile | Application control profile applied by the rule.
appact | Application action | What application control did.
incidentserialno | Incident number | Unique number for this security event.
duration | Duration | How long the connection lasted, in seconds.
durationdelta | Time since last update | Seconds since the previous log of the same session.
sentbyte | Data sent | Bytes from the source to the destination (upload).
rcvdbyte | Data received | Bytes from the destination back to the source (download).
sentpkt | Packets sent | Number of packets from source to destination.
rcvdpkt | Packets received | Number of packets from destination to source. 0 means nobody answered.
sentdelta | Sent since last update | Bytes sent since the previous log of the same session.
rcvddelta | Received since last update | Bytes received since the previous log of the same session.
sentpktdelta | Packets sent since last update | Packets sent since the previous log of the same session.
rcvdpktdelta | Packets received since last update | Packets received since the previous log of the same session.
lanin | LAN in | Bytes coming from the local network.
lanout | LAN out | Bytes going to the local network.
wanin | WAN in | Bytes coming from the internet side.
wanout | WAN out | Bytes going to the internet side.
wanoptapptype | WAN optimisation type | Type of WAN optimisation applied.
shapersentname | Upload limit | Bandwidth rule applied to upload.
shaperrcvdname | Download limit | Bandwidth rule applied to download.
shaperdropsentbyte | Upload dropped by limit | Upload bytes dropped by the bandwidth rule.
shaperdroprcvdbyte | Download dropped by limit | Download bytes dropped by the bandwidth rule.
shaperperipname | Per-IP limit | Bandwidth rule applied to each IP.
shapingpolicyid | Shaping rule number | Number of the traffic shaping rule.
shapingpolicyname | Shaping rule name | Name of the traffic shaping rule.
vpn | VPN name | VPN tunnel used by the traffic.
vpntype | VPN type | Type of VPN.
vwlid | SD-WAN rule | Number of the SD-WAN rule used.
vwlname | SD-WAN rule name | Name of the SD-WAN rule used.
vwlquality | SD-WAN quality | Why SD-WAN chose this link.
vwlservice | SD-WAN service | SD-WAN service matched.
vwpvlanid | Virtual wire VLAN | VLAN used in virtual wire mode.
user | User | User identified by the firewall.
unauthuser | Unverified user | User name seen in the traffic, not confirmed by a login.
unauthusersource | Unverified user source | How that user name was found.
group | User group | Group of the identified user.
authserver | Login server | Server that checked the user, such as LDAP or RADIUS.
authproto | Login protocol | Protocol used to log in.
authid | Login ID | Identifier used in the login.
fctuid | FortiClient ID | ID of the FortiClient installed on the machine.
identifier | ICMP identifier | Number used to match ping requests and replies.
comment | Comment | Free text from the firewall.
custom | Custom field | Field added by your administrator.
utmaction | Security profile action | What the security profiles (antivirus, IPS, web filter...) did with this session. Can be "block" even if the rule allowed it.
utmevent | Security event | Security profile that raised an event.
utmsubtype | Security event category | Category of the security event.
utmref | Security log link | Reference to the matching UTM log with the details.
countapp | Application events | Number of application control logs linked to this session.
countav | Antivirus events | Number of antivirus logs linked to this session. Above 0, look at the UTM logs.
countips | IPS events | Number of IPS logs linked to this session. Above 0, look at the UTM logs.
countweb | Web filter events | Number of web filter logs linked to this session.
countdns | DNS filter events | Number of DNS filter logs linked to this session.
countdlp | DLP events | Number of data leak logs linked to this session.
countemail | Email filter events | Number of email filter logs linked to this session.
countff | File filter events | Number of file filter logs linked to this session.
countssh | SSH events | Number of SSH inspection logs linked to this session.
countssl | SSL events | Number of SSL inspection logs linked to this session.
countwaf | WAF events | Number of web application firewall logs linked to this session.
countcifs | File share events | Number of file share inspection logs linked to this session.
crscore | Threat weight score | Points added to the source for this event. Higher means more suspicious to FortiGate.
craction | Threat weight reason | Code for why the points were added.
crlevel | Threat weight level | Level of that score: low, medium, high or critical.
severity | Severity | Severity Fortinet gives to the signature. It is about the attack type, not about whether it worked.
attack | Attack name | Name of the IPS signature or anomaly that matched.
attackid | Attack ID | Number of the signature. Search it on FortiGuard to read what it detects.
attackcontext | Attack content | The piece of traffic that matched the signature. Very useful to judge a false positive.
attackcontextid | Attack content part | Which part of the captured content this is.
ref | Reference | Link to the FortiGuard page of the threat.
cve | CVE | Public number of the vulnerability being targeted.
profile | Security profile | Name of the security profile that made the decision.
profiletype | Security profile type | Type of that profile.
direction | Direction | Which way the content was going.
msg | Message | Fortinet's own sentence about the event.
count | Repeat count | How many times the same event happened.
hostname | Website or host | Host name asked for by the client.
url | URL | Page or path that was requested.
urltype | URL type | Protocol of the URL.
urlsource | URL source | List that contained the URL.
urlfilteridx | URL filter entry | Position of the matching URL filter entry.
urlfilterlist | URL filter list | Name of the URL filter list.
reqtype | Request type | Whether the user asked for the page directly or was sent by another one.
referralurl | Previous page | Page that led to this request. Useful to find where a user came from.
cat | Category number | Number of the FortiGuard web category.
catdesc | Category | FortiGuard web category of the site.
agent | Browser or program | Program that made the request (user agent). Unusual names are worth a look.
httpmethod | HTTP method | GET asks for a page, POST sends data.
method | Method | How the match was made.
contenttype | Content type | Type of content in the answer.
keyword | Keyword | Word that triggered the filter.
banword | Banned word | Forbidden word found in the content.
quotatype | Quota type | Type of browsing quota.
quotaused | Quota used | Browsing quota already used.
quotamax | Quota maximum | Maximum browsing quota.
virus | Virus name | Name of the malware found.
virusid | Virus ID | Number of the malware on FortiGuard.
viruscat | Malware type | Kind of malware found.
dtype | Detection type | How the malware was detected.
filename | File name | Name of the file involved.
filesize | File size | Size of the file, in bytes.
filetype | File type | Type of the file, from its content.
filehash | File hash | Fingerprint of the file. Search it on VirusTotal.
filehashsrc | File hash source | Where that hash came from.
analyticscksum | File SHA-256 | Fingerprint of the file. Search it on VirusTotal.
analyticssubmit | Sent to sandbox | Whether the file was sent to FortiSandbox.
checksum | Checksum | Checksum of the file.
quarskip | Quarantine note | Whether the file was quarantined, and why not.
fsaverdict | Sandbox verdict | FortiSandbox opinion on the file.
qname | DNS name asked | Domain name the machine asked for. Key field in DNS logs.
qtype | DNS query type | Kind of DNS question (A, AAAA, MX, TXT...).
qtypeval | DNS query type number | Number of the DNS question type.
qclass | DNS class | Almost always IN (internet).
ipaddr | DNS answer | IP addresses returned for the name.
xid | DNS transaction | Number linking the DNS question and its answer.
rcode | DNS result code | Result of the DNS question.
botnetdomain | Botnet domain | Domain known as a botnet command server. Investigate the source machine.
botnetip | Botnet IP | IP known as a botnet command server. Investigate the source machine.
sscname | SaaS name | Known online service in the DNS answer.
domainfilteridx | Domain filter entry | Position of the matching domain filter entry.
domainfilterlist | Domain filter list | Name of the domain filter list.
from | Sender | Email sender.
to | Recipient | Email recipient.
sender | Sender | Email sender.
recipient | Recipient | Email recipient.
subject | Subject | Email subject.
attachment | Attachment | Whether the email had an attachment.
cc | Copy recipients | Email copy recipients.
size | Size | Size of the message.
filteridx | Filter ID | Number of the matching filter.
filtername | Filter name | Name of the matching filter.
filtertype | Filter type | Type of the matching filter.
filtercat | Filter category | Whether the filter looks at files or messages.
sensitivity | Sensitivity | Sensitivity level of the matched data.
epoch | Event reference | Internal reference of the event.
eventid | Event number | Internal number of the event.
rulename | Matching rule | Rule inside the profile that matched.
scertcname | Server certificate name | Name on the website's certificate.
scertissuer | Server certificate issuer | Who signed the website's certificate.
sni | Requested server name | Server name announced when the encrypted connection started.
tlsver | TLS version | Version of the encryption protocol. TLS 1.0 and 1.1 are outdated.
cipher | Cipher | Encryption method used.
certhash | Certificate fingerprint | Fingerprint of the certificate.
eventsubtype | Event detail | More precise type for SSL events.
sshcommand | SSH command | Command seen in the SSH session.
login | Login name | Login used in the session.
channel | Channel | Channel of the session.
status | Status | Result of the operation.
reason | Reason | Why it succeeded or failed.
ui | Access method | How the person connected to the firewall, for example https(10.0.0.5) or ssh.
method | Method | Method used.
sn | Serial or sequence | Serial or sequence number.
cfgpath | Setting changed | Part of the configuration that was changed.
cfgobj | Object changed | Object that was changed.
cfgattr | Change made | Old and new values.
cfgtid | Change ID | Number of the configuration change.
remip | Remote IP | Public IP of the remote side of the VPN. Check it when a login looks unusual.
locip | Local IP | Firewall IP used by the VPN.
remport | Remote port | Port of the remote side.
locport | Local port | Port on the firewall side.
outintf | Outgoing interface | Interface used by the VPN.
cookies | IKE cookies | Internal IDs of the IPsec negotiation.
tunneltype | Tunnel type | Type of VPN tunnel.
tunnelid | Tunnel ID | Number of the tunnel. Use it to link the connection and disconnection logs.
tunnelip | Tunnel IP | Internal address given to the VPN user. Search this IP to see what they did.
vpntunnel | Tunnel name | Name of the VPN tunnel.
xauthuser | VPN user | User logged in to the IPsec VPN.
xauthgroup | VPN group | Group of the VPN user.
assignip | Assigned IP | Internal address given to the VPN client.
dst_host | Requested host | Host requested through the VPN portal.
nextstat | Next update | Seconds until the next statistics log.
init | Started by | Which side started the negotiation.
mode | Mode | Negotiation mode.
stage | Stage | Step of the negotiation.
role | Role | Whether this firewall started or answered the negotiation.
result | Result | Result of the step.
esptransform | ESP encryption | Encryption used by the tunnel.
espauth | ESP integrity | Integrity check used by the tunnel.
error_num | Error | Error reported by the negotiation.
spi | SPI | Tunnel identifier.
peer_notif | Peer message | Message sent by the other side.
cpu | CPU | CPU use, in percent.
mem | Memory | Memory use, in percent.
totalsession | Open sessions | Number of connections open on the firewall.
disk | Disk | Disk use, in percent.
bandwidth | Bandwidth | Traffic in and out.
setuprate | New sessions per second | Connections created per second.
sysuptime | Uptime | How long the firewall has been running.
interface | Interface | Interface concerned.
ip | IP | IP address concerned.
mac | MAC | Hardware address concerned.
lease | Lease | Duration of the DHCP address, in seconds.
dhcp_msg | DHCP message | DHCP step.
gateway | Gateway | Gateway concerned.
server | Server | Server concerned.
name | Name | Name of the object concerned.
tamperstat | Tampering | Whether the log may have been altered.
accessproxy | ZTNA proxy | Access proxy used.
accessctrl | ZTNA access rule | Access control rule used.
clientdeviceid | Client device ID | ID of the client device.
clientdevicetags | Client device tags | Security tags of the client device.
clientcert | Client certificate | Whether the client showed a certificate.
gatewayid | ZTNA gateway | Gateway used.
vip | Virtual IP | Published address used for an internal server.
fwdsrv | Forward server | Proxy the traffic was sent to.
emsconnection | EMS connection | State of the link with FortiClient EMS.
srcremote | Remote source | Remote address of the client.
ap | Wi-Fi access point | Access point used.
apsn | Access point serial | Serial number of the access point.
collectedemail | Collected email | Email address given by the user.
saasname | SaaS application | Online application used.
forwardedfor | Original client IP | Real client address when the traffic came through a proxy (X-Forwarded-For).
rawdata | Raw data | Extra technical data about the match.
rawdataid | Raw data part | Which part of the raw data this is.
psrcport | Original source port | Source port before the proxy.
pdstport | Original destination port | Destination port before the proxy.
trueclntip | True client IP | Real client address behind a proxy.
srcclustername | Source cluster | Cluster of the source.
dstclustername | Destination cluster | Cluster of the destination.
`);
  const REP = map(`
1|Known malicious (phishing, botnet).
2|High-risk services such as Tor, proxies and P2P.
3|Not verified. Default score for unknown addresses.
4|Reputable. Fortinet gives social media sites as the example.
5|Known and verified safe site.`);
  const ROLE = map(`
lan|Internal network.
wan|Internet side.
dmz|Zone for servers reachable from outside.
undefined|Nobody set a role on this interface. It says nothing about safety.`);
  const FORTI_V = {
    type: map(`
traffic|A connection going through or to the firewall.
utm|A security profile (antivirus, IPS, web filter...) saw something.
event|Something about the firewall itself: login, VPN, configuration, system.`),
    subtype: map(`
forward|Traffic crossing the firewall from one network to another.
local|Traffic to or from the firewall itself.
multicast|Traffic sent to a group of receivers.
sniffer|Traffic only observed, not controlled.
ztna|Traffic through Zero Trust access.
ips|Intrusion prevention: a known attack pattern was seen.
virus|Antivirus: malware or a suspicious file was seen.
webfilter|Web filter: a website visit was checked.
dns|DNS filter: a domain name lookup was checked.
app-ctrl|Application control: an application was recognised.
anomaly|DoS protection: too many connections or strange packets.
emailfilter|Email filter: a message was checked.
dlp|Data leak prevention: sensitive content was seen.
waf|Web application firewall: an attack on a website was checked.
ssh|SSH inspection.
ssl|SSL/TLS inspection.
file-filter|File filter: a file type was checked.
cifs|File share inspection.
icap|Content sent to an external scanner.
voip|Voice traffic.
gtp|Mobile network traffic.
virtual-patch|A vulnerability was protected by a virtual patch.
casb|Use of an online application was checked.
system|System event, such as an administrator login or a configuration change.
vpn|VPN event.
user|User authentication event.
router|Routing event.
ha|High availability (cluster) event.
wireless|Wi-Fi event.
endpoint|FortiClient event.
wad|Proxy event.
security-rating|Security audit result.
fortiextender|FortiExtender event.
connector|External connector event.
sdwan|SD-WAN event.`),
    level: map(`
emergency|The system is unusable.
alert|Immediate action is needed.
critical|A function is affected.
error|An error happened.
warning|A function could be affected.
notice|Normal but worth recording. Most traffic logs use this.
information|General information.
debug|Debug detail.`),
    action: map(`
accept|Allowed. On a TCP connection this often means the log was written while the session was still open. For UDP and ping it is the normal end.
close|Allowed, and it ended normally.
client-rst|Allowed, then the client (source) cut it short with a TCP reset.
server-rst|Allowed, then the server (destination) cut it short with a TCP reset.
timeout|Allowed, but it ended because nothing happened for too long.
deny|Blocked by a firewall rule.
start|Allowed. The log was written when the connection opened.
dns|The DNS question returned an error.
ip-conn|Allowed by the firewall, but the destination never answered.
blocked|Blocked by a security profile.
block|Blocked by a security profile.
passthrough|Checked and allowed to continue.
pass|Checked and allowed.
monitored|Allowed and only recorded.
detected|Seen but NOT blocked. The traffic reached its destination.
dropped|The packets were thrown away, so the attack did not get through.
reset|The connection was cut by the firewall.
reset_client|The connection was cut on the client side.
reset_server|The connection was cut on the server side.
drop_session|The whole connection was dropped.
pass_session|The whole connection was allowed.
clear_session|The connection was removed from the firewall.
exempt|Skipped, because of an exception in the profile.
redirect|Sent to another address, for example a block page.
quarantine|The source was put in quarantine.
tunnel-up|The VPN tunnel is connected.
tunnel-down|The VPN tunnel is disconnected.
tunnel-stats|Regular update about a VPN tunnel that is still open.
ssl-new-con|A new SSL VPN connection was opened. The user is not logged in yet.
ssl-login-fail|An SSL VPN login failed.
ssl-alert|SSL VPN connection alert.
ssl-exit-error|The SSL VPN connection ended with an error.
ssl-web-pass|Access through the SSL VPN web portal was allowed.
ssl-web-deny|Access through the SSL VPN web portal was refused.
negotiate|The two VPN sides are agreeing on settings.
phase1-down|The first stage of the IPsec VPN went down.
phase2-up|The second stage of the IPsec VPN is up.
phase2-down|The second stage of the IPsec VPN went down.
install_sa|New VPN keys were installed.
delete_ipsec_sa|Old VPN keys were removed.
delete_phase1_sa|Old VPN keys were removed.
dpd|The firewall checked whether the other VPN side is still alive.
login|A login attempt.
logout|A logout.
authentication|A user authentication attempt.
add|An object was added.
edit|An object was changed.
delete|An object was deleted.
perf-stats|Regular performance report.
interface-stat-change|An interface went up or down.`),
    utmaction: map(`
allow|The security profiles let the session continue.
block|A security profile blocked the session, even if the firewall rule allowed it.
reset|A security profile cut the connection.
traffic-shape|The session was slowed down.`),
    trandisp: map(`
noop|No address translation. Both sides see the real addresses.
snat|Source NAT. The source address was replaced, normally so internal machines can reach the internet.
dnat|Destination NAT. A public address was redirected to an internal server.
snat+dnat|Both addresses were replaced.`),
    policytype: map(`
policy|Normal firewall rule.
policy6|Normal IPv6 firewall rule.
local-in-policy|Rule for traffic to the firewall itself.
proxy-policy|Proxy rule.
security-policy|Rule in policy-based mode.
interface-policy|Interface rule.
sniffer|Observation only.
shaping-policy|Bandwidth rule.
multicast-policy|Multicast rule.`),
    appact: map(`
detected|Recognised, not blocked.
pass|Recognised and allowed.
block|Blocked by application control.
reset|Cut by application control.
monitored|Allowed and recorded.`),
    apprisk: map(`
low|Low general risk.
elevated|Slightly raised. Very common for normal cloud apps.
medium|Medium general risk.
high|High general risk, such as remote access or file sharing tools.
critical|Very high risk, such as tools made to bypass security.`),
    appcat: map(`
unscanned|Application control did not check this session.
unknown|The application could not be recognised.`),
    severity: map(`
info|Information only.
information|Information only.
low|Low severity signature.
medium|Medium severity signature.
high|High severity signature.
critical|Critical signature. Check quickly whether it was blocked.`),
    crlevel: map(`
low|Low score.
medium|Medium score.
high|High score.
critical|Critical score.`),
    direction: map(`
outgoing|From the client to the server.
incoming|From the server to the client.
request|In the request.
response|In the answer.`),
    status: map(`
success|It worked.
succeed|It worked.
failed|It failed.
failure|It failed.
fail|It failed.
negotiate_error|The two VPN sides could not agree.`),
    reqtype: map(`
direct|The client asked for this address directly.
referral|The client was sent here by another page.`),
    srcintfrole: ROLE, dstintfrole: ROLE, srcreputation: REP, dstreputation: REP,
    srcserver: map('0|Not detected as a server.\n1|Detected as a server.'), dstserver: map('0|Not detected as a server.\n1|Detected as a server.'),
    srccountry: map('Reserved|Private or special address, so no country.'), dstcountry: map('Reserved|Private or special address, so no country.'),
    dstcity: map('Undefined|City not known.'), srccity: map('Undefined|City not known.'),
    dstdevtype: map('Unknown|The firewall could not identify the device. This is common and not suspicious.'), dstosname: map('Unknown|The firewall could not identify the system. This is common and not suspicious.'),
    fsaverdict: map('clean|Nothing malicious found.\nmalicious|The file is malicious.\nhigh risk|The file is very suspicious.\nmedium risk|The file is suspicious.\nlow risk|The file is slightly suspicious.'),
    craction: map('131072|The connection was blocked.\n262144|The connection failed.'),
    tunneltype: map('ssl-tunnel|Full VPN with FortiClient.\nssl-web|VPN through the web portal.\nssl|SSL VPN.\nipsec|IPsec VPN.'),
    analyticssubmit: map('true|Sent to the sandbox.\nfalse|Not sent to the sandbox.')
  };
  const FORTI_ID = map(`
2|Traffic was allowed.
3|The firewall blocked the connection. FortiGate calls this a traffic violation.
4|A connection started. Written because logging at session start is enabled.
5|ICMP traffic was allowed.
6|ICMP traffic was blocked.
7|The packet was invalid.
13|A connection crossing the firewall ended. This is the final log with the totals.
14|A connection to or from the firewall itself ended.
15|A connection crossing the firewall started.
20|A progress report on a connection that is still open. FortiGate writes one about every two minutes for long sessions, so expect several for the same session number.`);

  // ---------- Palo Alto: field order per log type ----------
  const list = s => s.trim().split(/\s*,\s*/);
  const HEAD = 'future1,receive_time,serial,type,subtype,future2,time_generated';
  const SESSION = 'src,dst,natsrc,natdst,rule,srcuser,dstuser,app,vsys,from,to,inbound_if,outbound_if,logset,future3,sessionid,repeatcnt,sport,dport,natsport,natdport,flags,proto,action';
  const DG = 'dg_hier_level_1,dg_hier_level_2,dg_hier_level_3,dg_hier_level_4,vsys_name,device_name';
  const DEV = ['src', 'dst'].map(s => ['category', 'profile', 'model', 'vendor', 'osfamily', 'osversion', 'host', 'mac'].map(f => `${s}_${f}`).join(',')).join(',');
  const APPX = 'subcategory_of_app,category_of_app,technology_of_app,risk_of_app,characteristic_of_app,container_of_app';
  const ORDER = {
    TRAFFIC: list(`${HEAD},${SESSION},bytes,bytes_sent,bytes_received,packets,start,elapsed,category,future4,seqno,actionflags,srcloc,dstloc,future5,pkts_sent,pkts_received,session_end_reason,${DG},action_source,src_uuid,dst_uuid,tunnelid,monitortag,parent_session_id,parent_start_time,tunnel,assoc_id,chunks,chunks_sent,chunks_received,rule_uuid,http2_connection,link_change_count,policy_id,link_switches,sdwan_cluster,sdwan_device_type,sdwan_cluster_type,sdwan_site,dynusergroup_name,xff_ip,${DEV},container_id,pod_namespace,pod_name,src_edl,dst_edl,hostid,serialnumber,src_dag,dst_dag,session_owner,high_res_timestamp,nssai_sst,nssai_sd,${APPX},tunneled_app,is_saas_of_app,sanctioned_state_of_app,offloaded,flow_type,cluster_name,ai_traffic,ai_fwd_error,k8s_cluster_id`),
    THREAT: list(`${HEAD},${SESSION},misc,threatid,category,severity,direction,seqno,actionflags,srcloc,dstloc,future4,contenttype,pcap_id,filedigest,cloud,url_idx,user_agent,filetype,xff,referer,sender,subject,recipient,reportid,${DG},future5,src_uuid,dst_uuid,http_method,tunnelid,monitortag,parent_session_id,parent_start_time,tunnel,thr_category,contentver,future6,assoc_id,ppid,http_headers,url_category_list,rule_uuid,http2_connection,dynusergroup_name,xff_ip,${DEV},container_id,pod_namespace,pod_name,src_edl,dst_edl,hostid,serialnumber,domain_edl,src_dag,dst_dag,partial_hash,high_res_timestamp,reason,justification,nssai_sst,${APPX},tunneled_app,is_saas_of_app,sanctioned_state_of_app,cloud_reportid,flow_type,cluster_name`),
    SYSTEM: list(`${HEAD},vsys,eventid,object,future3,future4,module,severity,opaque,seqno,actionflags,${DG},future5,future6,high_res_timestamp`),
    CONFIG: list(`${HEAD},host,vsys,cmd,admin,client,result,path,seqno,actionflags,${DG},dg_id,comment,future3,high_res_timestamp`),
    GLOBALPROTECT: list(`${HEAD},vsys,eventid,stage,auth_method,tunnel_type,srcuser,srcregion,machinename,public_ip,public_ipv6,private_ip,private_ipv6,hostid,serialnumber,client_ver,client_os,client_os_ver,repeatcnt,reason,error,opaque,status,location,login_duration,connect_method,error_code,portal,seqno,actionflags,high_res_timestamp,selection_type,response_time,priority,attempted_gateways,gateway,${DG},vsys_id,cluster_name`),
    USERID: list(`${HEAD},vsys,ip,user,datasourcename,eventid,repeatcnt,timeout,beginport,endport,datasource,datasourcetype,seqno,actionflags,${DG},vsys_id,factortype,factorcompletiontime,factorno,ugflags,userbysource,tag_name,high_res_timestamp,origindatasource,future3,cluster_name`),
    AUTHENTICATION: list(`${HEAD},vsys,ip,user,normalize_user,object,authpolicy,repeatcnt,authid,vendor,logset,serverprofile,desc,clienttype,event,factorno,seqno,actionflags,${DG},vsys_id,authproto,rule_uuid,high_res_timestamp,src_category,src_profile,src_model,src_vendor,src_osfamily,src_osversion,src_host,src_mac,region,future3,user_agent,sessionid,cluster_name`),
    HIPMATCH: list(`${HEAD},srcuser,vsys,machinename,os,src,matchname,repeatcnt,matchtype,future3,future4,seqno,actionflags,${DG},vsys_id,srcipv6,hostid,serialnumber,mac,high_res_timestamp,cluster_name`),
    DECRYPTION: list(`future1,receive_time,serial,type,subtype,config_ver,time_generated,${SESSION.replace('future3', 'time_received')},tunnel,future3,future4,src_uuid,dst_uuid,rule_uuid,hs_stage_c2f,hs_stage_f2s,tls_version,tls_keyxchg,tls_enc,tls_auth,policy_name,ec_curve,err_index,root_status,chain_status,proxy_type,cert_serial,fingerprint,notbefore,notafter,cert_ver,cert_size,cn_len,issuer_len,rootcn_len,sni_len,cert_flags,cn,issuer_cn,root_cn,sni,error,container_id,pod_namespace,pod_name,src_edl,dst_edl,src_dag,dst_dag,high_res_timestamp,${DEV},seqno,actionflags,${DG},vsys_id,${APPX},is_saas_of_app,sanctioned_state_of_app,cluster_name`)
  };
  const dev = (s, w) => `
${s}_category | ${w} device category | Kind of device, from Device-ID.
${s}_profile | ${w} device profile | Device profile, from Device-ID.
${s}_model | ${w} device model | Model of the device.
${s}_vendor | ${w} device maker | Maker of the device.
${s}_osfamily | ${w} system | Operating system family.
${s}_osversion | ${w} system version | Operating system version.
${s}_host | ${w} hostname | Name of the device.
${s}_mac | ${w} MAC | Hardware address of the device.
${s}_uuid | ${w} VM ID | ID of the virtual machine, in VMware NSX setups.
${s}_edl | ${w} external list | External block or allow list that contains this address. Check which list it is.
${s}_dag | ${w} dynamic group | Dynamic address group that contains this address.`;
  const PAN = table(`
receive_time | Received time | When the firewall's management side received the log.
serial | Firewall serial | Serial number of the firewall.
type | Log family | Main family of the log.
subtype | Log category | More precise category inside the family.
time_generated | Time | When the event happened on the firewall.
time_received | Time logged | When the event was logged.
high_res_timestamp | Exact time | Same moment, with milliseconds and time zone.
src | Source IP | Who started the connection.
dst | Destination IP | Who received the connection.
natsrc | Source IP after NAT | Address the other side sees. 0.0.0.0 means no translation.
natdst | Destination IP after NAT | Real destination behind the firewall. 0.0.0.0 means no translation.
rule | Rule name | Firewall rule that matched. Someone wrote it, so it may not describe the real traffic.
srcuser | Source user | User logged in on the source machine, if User-ID is active. Empty means not identified.
dstuser | Destination user | User logged in on the destination machine, if known.
app | Application (App-ID) | Application recognised by looking at the traffic itself, not just the port.
vsys | Virtual firewall | A Palo Alto can be split into several virtual firewalls. "vsys1" is the default one.
from | Source zone | Security zone where the traffic came from.
to | Destination zone | Security zone where the traffic went.
inbound_if | Incoming interface | Firewall interface where the traffic came in.
outbound_if | Outgoing interface | Firewall interface where the traffic went out.
logset | Log forwarding profile | Profile that decides where this log is sent, for example your SIEM. It is not an alert name.
sessionid | Session number | Number of this connection on the firewall. Use it to link traffic and threat logs.
repeatcnt | Repeat count | How many similar sessions were grouped in this log.
sport | Source port | Temporary port picked by the client. It rarely matters.
dport | Destination port | The service being contacted. This is the port that matters for the analysis.
natsport | Source port after NAT | 0 means no translation.
natdport | Destination port after NAT | 0 means no translation.
flags | Session flags | Technical details about the session, packed in one hexadecimal number.
proto | Protocol | Network protocol.
action | Action | What the firewall did.
bytes | Total data | Bytes in both directions.
bytes_sent | Data sent | Bytes from the source to the destination (upload).
bytes_received | Data received | Bytes from the destination back to the source (download).
packets | Total packets | Packets in both directions.
start | Start time | When the connection started.
elapsed | Duration | How long the connection lasted, in seconds.
category | URL category | Category of the website or verdict. "any" means no category applies.
seqno | Log number | Counter that makes each log unique.
actionflags | Forwarded to Panorama | Whether the log was sent to Panorama. 0x0 means it was not.
srcloc | Source country | Country of the source, or the private range it belongs to.
dstloc | Destination country | Country of the destination, or the private range it belongs to.
pkts_sent | Packets sent | Packets from source to destination.
pkts_received | Packets received | Packets from destination to source. 0 means nobody answered.
session_end_reason | Why it ended | Reason the connection finished.
dg_hier_level_1 | Device group 1 | Position of the firewall in Panorama. 0 means not used.
dg_hier_level_2 | Device group 2 | Position of the firewall in Panorama. 0 means not used.
dg_hier_level_3 | Device group 3 | Position of the firewall in Panorama. 0 means not used.
dg_hier_level_4 | Device group 4 | Position of the firewall in Panorama. 0 means not used.
vsys_name | Virtual firewall name | Name given to the virtual firewall.
vsys_id | Virtual firewall ID | Number of the virtual firewall.
device_name | Firewall name | Name of the firewall that wrote the log.
action_source | Decided by | What decided the action: a rule or an application setting.
tunnelid | Tunnel ID | ID of the inspected tunnel, or of the mobile subscriber. 0 means none.
monitortag | Tunnel tag | Tag of the tunnel, or mobile device ID.
parent_session_id | Parent session | Session of the tunnel that carries this one. 0 means none.
parent_start_time | Parent start time | When that parent session started.
tunnel | Tunnel type | Type of tunnel, such as GRE or IPsec.
assoc_id | SCTP association | Only for SCTP traffic.
chunks | SCTP chunks | Only for SCTP traffic.
chunks_sent | SCTP chunks sent | Only for SCTP traffic.
chunks_received | SCTP chunks received | Only for SCTP traffic.
ppid | SCTP payload | Only for SCTP traffic.
rule_uuid | Rule ID | Permanent internal ID of the rule. It stays the same if the rule is renamed.
http2_connection | HTTP/2 connection | Parent HTTP/2 session. 0 means none.
link_change_count | Link changes | SD-WAN: how many times the link changed.
policy_id | SD-WAN rule | SD-WAN rule used.
link_switches | Link switch details | SD-WAN: details of the link changes.
sdwan_cluster | SD-WAN cluster | Name of the SD-WAN cluster.
sdwan_device_type | SD-WAN device type | Hub or branch.
sdwan_cluster_type | SD-WAN cluster type | Mesh or hub-spoke.
sdwan_site | SD-WAN site | Name of the SD-WAN site.
dynusergroup_name | Dynamic user group | Dynamic group of the user.
xff_ip | Original client IP | Real client address when the traffic came through a proxy.
container_id | Container ID | Container concerned.
pod_namespace | Pod namespace | Kubernetes namespace.
pod_name | Pod name | Kubernetes pod.
k8s_cluster_id | Kubernetes cluster | Kubernetes cluster concerned.
hostid | Host ID | Unique ID given by GlobalProtect to the machine.
serialnumber | Machine serial | Serial number of the user's machine.
session_owner | Session owner | In a cluster, which firewall handled the session.
nssai_sst | 5G slice type | Only for 5G networks.
nssai_sd | 5G slice detail | Only for 5G networks.
subcategory_of_app | Application subcategory | More precise family of the application.
category_of_app | Application category | Family of the application.
technology_of_app | Application technology | How the application works.
risk_of_app | Application risk | General risk of the application, 1 (low) to 5 (high). It is not a verdict on this connection.
characteristic_of_app | Application traits | General traits of this application everywhere. "used-by-malware" means malware can use it, not that malware was found here.
container_of_app | Parent application | Parent application, if any.
tunneled_app | Tunnelled application | Application carried inside another one.
is_saas_of_app | Online service (SaaS) | Whether the application is an online service.
sanctioned_state_of_app | Approved by the company | Whether your administrator marked it as approved. "no" is the default, so it is not an alert.
offloaded | Hardware accelerated | 1 if the session was handled by the fast hardware path.
flow_type | Proxy traffic | Whether the traffic went through the firewall's web proxy.
cluster_name | Cluster name | Name of the firewall cluster.
ai_traffic | AI traffic | Whether the session is AI application traffic.
ai_fwd_error | AI inspection error | Error while sending AI traffic for inspection.
misc | URL or file name | Website, URL or file concerned.
threatid | Threat | Name and number of the signature. Search the number in Palo Alto's Threat Vault.
severity | Severity | Severity of the threat or event. It does not say whether the attack worked.
direction | Direction | Which way the attack was going.
contenttype | Content type | Type of content in the web answer.
pcap_id | Packet capture | ID of the packet capture. 0 means there is none.
filedigest | File hash | SHA-256 fingerprint of the file. Search it on VirusTotal.
cloud | WildFire cloud | WildFire server that analysed the file.
url_idx | URL number | Links several URL logs of the same session.
user_agent | Browser or program | Program that made the request. Unusual names are worth a look.
filetype | File type | Type of the file.
xff | X-Forwarded-For | Real client address given by a proxy.
referer | Previous page | Page that led to this request.
sender | Email sender | Sender of the email.
subject | Email subject | Subject of the email.
recipient | Email recipient | Recipient of the email.
reportid | WildFire report | Number of the WildFire report.
http_method | HTTP method | GET asks for a page, POST sends data.
thr_category | Threat category | Kind of threat.
contentver | Signature version | Version of the threat database used.
http_headers | HTTP headers | Extra headers of the request.
url_category_list | URL categories | All categories of the website.
domain_edl | Domain list | External domain list that matched.
partial_hash | Partial hash | Fingerprint used by machine learning detection.
reason | Reason | Why this happened.
justification | Justification | Text typed by the user to continue.
cloud_reportid | Cloud report | ID of the cloud report.
eventid | Event name | Name of the system event.
object | Object | Object concerned by the event.
module | Module | Part of the firewall that wrote the event.
opaque | Description | The firewall's own sentence about the event.
host | Administrator IP | Machine the administrator connected from.
cmd | Command | What the administrator did.
admin | Administrator | Account that made the change.
client | Access method | How the administrator was connected.
result | Result | Result of the command.
path | Setting changed | Part of the configuration that was changed.
dg_id | Device group | Device group concerned.
comment | Comment | Comment typed by the administrator.
stage | Stage | Step of the VPN connection.
auth_method | Login method | How the user logged in.
tunnel_type | Tunnel type | IPsec or SSL.
srcregion | User country | Country the user connected from.
machinename | Machine name | Name of the user's machine.
public_ip | Public IP | Internet address of the user. Check it when a login looks unusual.
public_ipv6 | Public IPv6 | Internet IPv6 address of the user.
private_ip | VPN IP | Internal address given to the user. Search this IP to see what they did.
private_ipv6 | VPN IPv6 | Internal IPv6 address given to the user.
client_ver | GlobalProtect version | Version of the VPN program.
client_os | System | Operating system of the machine.
client_os_ver | System version | Version of that system.
error | Error | Error reported.
status | Status | Whether it worked.
location | Location | Location set by the administrator.
login_duration | Connection time | How long the user was connected, in seconds.
connect_method | Connection mode | How the VPN was started.
error_code | Error code | Number of the error.
portal | Portal | GlobalProtect portal or gateway name.
selection_type | Gateway choice | How the gateway was chosen.
response_time | Response time | Gateway response time, in milliseconds.
priority | Priority | Priority of the gateway.
attempted_gateways | Gateways tried | Gateways tried before connecting.
gateway | Gateway | Gateway used.
ip | IP address | Address of the user.
user | User | User concerned.
normalize_user | User (normalised) | User name in standard form.
datasourcename | Source name | Server that gave the user information.
datasource | Data source | Where the user information came from.
datasourcetype | Data source type | How the user information was found.
timeout | Timeout | Seconds before this user and IP link is forgotten.
beginport | First port | First port, for shared servers.
endport | Last port | Last port, for shared servers.
factortype | Second factor | Kind of second login check.
factorcompletiontime | Second factor time | When the second check was done.
factorno | Factor number | Which login step this is.
ugflags | User group flags | Technical flags about the user's groups.
userbysource | User as received | User name exactly as the source sent it.
tag_name | Tag | Tag given to the user.
origindatasource | Original source | First source of the information.
authpolicy | Authentication rule | Rule that asked for the login.
authid | Login ID | Links the steps of the same login.
vendor | Second factor vendor | Company providing the second check.
serverprofile | Login server profile | Server settings used to check the user.
desc | Description | The firewall's own sentence about the event.
clienttype | Client type | What the user was logging in to.
event | Result | Result of the login.
authproto | Login protocol | Protocol used to log in.
region | Country | Country the user connected from.
os | System | Operating system of the machine.
matchname | HIP rule | Name of the machine check that matched.
matchtype | HIP type | Whether it is a check object or a full profile.
srcipv6 | Source IPv6 | IPv6 address of the machine.
mac | MAC | Hardware address of the machine.
config_ver | Config version | Software version of the log format.
hs_stage_c2f | Handshake client side | Step reached between the client and the firewall.
hs_stage_f2s | Handshake server side | Step reached between the firewall and the server.
tls_version | TLS version | Version of the encryption protocol. TLS 1.0 and 1.1 are outdated.
tls_keyxchg | Key exchange | How the encryption keys were agreed.
tls_enc | Encryption | Encryption method used.
tls_auth | Integrity check | Hash method used.
policy_name | Decryption rule | Decryption rule that matched.
ec_curve | Elliptic curve | Curve used for the keys.
err_index | Error type | Kind of decryption error.
root_status | Root certificate | Whether the root certificate is trusted.
chain_status | Certificate chain | Whether the certificate chain is trusted.
proxy_type | Decryption type | How the traffic was decrypted.
cert_serial | Certificate serial | Serial number of the certificate.
fingerprint | Certificate fingerprint | Fingerprint of the certificate.
notbefore | Valid from | Start date of the certificate.
notafter | Valid until | End date of the certificate.
cert_ver | Certificate version | Version of the certificate format.
cert_size | Key size | Size of the certificate key.
cn_len | Name length | Length of the certificate name.
issuer_len | Issuer length | Length of the issuer name.
rootcn_len | Root length | Length of the root name.
sni_len | Server name length | Length of the requested server name.
cert_flags | Certificate flags | Technical flags about the certificate.
cn | Certificate name | Name on the certificate.
issuer_cn | Certificate issuer | Who signed the certificate.
root_cn | Root authority | Top authority of the certificate.
sni | Requested server name | Server name announced when the encrypted connection started.
${dev('src', 'Source')}
${dev('dst', 'Destination')}
`);
  const SEV = map(`
critical|Very serious. Check quickly whether it was blocked.
high|Serious.
medium|Moderate.
low|Minor.
informational|Information only.`);
  const ZERO = map('0.0.0.0|No address translation.');
  const NONE = map('0|Not used here.');
  const PAN_V = {
    type: map(`
TRAFFIC|A connection going through the firewall.
THREAT|A security check saw something: attack, malware, URL or file.
SYSTEM|Something about the firewall itself.
CONFIG|An administrator changed something.
GLOBALPROTECT|VPN connection of a user.
USERID|The firewall linked a user to an IP address, or removed the link.
AUTHENTICATION|A user login.
HIPMATCH|Security check of a VPN user's machine.
DECRYPTION|Decryption of encrypted traffic.`),
    subtype: map(`
start|The connection opened. Totals are not final yet.
end|The connection finished. This is the final log with the totals.
drop|Dropped before the application was known, because a rule said so or no rule allowed it.
deny|Blocked after the application was recognised.
alive|Progress report on a connection that is still open.
data|A data pattern matched a Data Filtering profile.
file|A file type matched a File Blocking profile.
flood|Too many packets: flood detected by Zone Protection.
packet|Abnormal packets detected by Zone Protection.
scan|A port or host scan was detected.
spyware|Anti-Spyware: possible contact with a malware server.
url|URL filtering: a website visit was checked.
virus|Antivirus: malware was found.
ml-virus|Malware found by machine learning.
vulnerability|Vulnerability Protection: an exploit attempt was seen.
wildfire|WildFire gave its verdict on a file.
wildfire-virus|Malware found with a WildFire signature.
login|The user logged in.
logout|The user logged out.
register-tag|A tag was added to the user.
unregister-tag|A tag was removed from the user.
general|General system event.
auth|Login event on the firewall.
ha|High availability (cluster) event.
hw|Hardware event.
vpn|IPsec VPN event.
globalprotect|GlobalProtect VPN event.
global-protect|GlobalProtect VPN event.
dhcp|DHCP event.
dos|Denial-of-service protection event.
routing|Routing event.
crypto|Encryption event.
port|Network port event.
nat|Address translation event.
userid|User-ID event.
url-filtering|URL filtering event.
sslmgr|SSL manager event.
ntpd|Time sync event.`),
    action: map(`
allow|Allowed.
deny|Blocked by a rule.
drop|Blocked silently. The source gets no answer.
drop-icmp|Blocked, and the source was told the destination is unreachable.
drop ICMP|Blocked, and the source was told the destination is unreachable.
reset both|Blocked, and both sides were cut with a TCP reset.
reset client|Blocked, and the client side was cut.
reset server|Blocked, and the server side was cut.
reset-both|Blocked, and both sides were cut with a TCP reset.
reset-client|Blocked, and the client side was cut.
reset-server|Blocked, and the server side was cut.
alert|Seen but NOT blocked. The traffic reached its destination.
drop-all-packets|All packets of the session were dropped.
block-ip|The client's IP address was blocked for a while.
block-url|The website was blocked because of its category.
block-continue|A warning page was shown. The user can choose to continue.
continue|The user saw the warning page and continued.
block-override|The website needs an administrator password.
override|The password was correct and the website was opened.
override-lockout|Too many wrong passwords. The source is blocked from trying again.
random-drop|Flood protection dropped some packets at random.
sinkhole|The DNS answer was replaced by a trap address, so the machine did not reach the bad domain. Investigate the source machine.
syncookie-sent|Flood protection checked the source before accepting it.
block|The file was blocked.`),
    session_end_reason: map(`
tcp-fin|Both sides closed it properly. This is the normal ending.
tcp-rst-from-client|The client cut the connection with a TCP reset.
tcp-rst-from-server|The server cut or refused the connection with a TCP reset.
aged-out|Nothing happened for too long. Normal for UDP. For TCP it can mean nobody answered.
threat|The firewall found a threat and blocked it. Look for the THREAT log with the same session number.
policy-deny|A rule blocked it.
decrypt-cert-validation|Decryption stopped because of a certificate problem.
decrypt-unsupport-param|Decryption stopped because the encryption used is not supported.
decrypt-error|Decryption stopped because of an error.
resources-unavailable|The firewall hit a resource limit.
tcp-reuse|The same ports were reused, so the old session was closed.
decoder|A new connection was found inside the same session.
unknown|The reason is not known.
n/a|Not applicable, because the log was not written at the end.`),
    action_source: map(`
from-policy|A firewall rule decided.
from-application|An application setting decided.`),
    severity: SEV,
    direction: map(`
client-to-server|From the client to the server.
server-to-client|From the server to the client.
0|From the client to the server.
1|From the server to the client.`),
    risk_of_app: map(`
1|Very low.
2|Low.
3|Medium.
4|High. Common for powerful but normal tools such as SSH.
5|Very high.`),
    category: map(`
any|No category applies.
benign|WildFire: the file is clean.
grayware|WildFire: unwanted but not clearly malicious.
malicious|WildFire: the file is malicious.
phishing|The site tries to steal passwords.
malware|The site hosts malware.
command-and-control|The site is used to control infected machines.
unknown|Not classified yet. Often new sites.
newly-registered-domain|Recently created domain. Often used in attacks.`),
    status: map('success|It worked.\nfailure|It failed.'),
    result: map('Submitted|Sent, waiting.\nSucceeded|It worked.\nFailed|It failed.\nUnauthorized|The administrator did not have the right.'),
    cmd: map('add|Something was added.\nclone|Something was copied.\ncommit|The changes were applied to the firewall.\ndelete|Something was deleted.\nedit|Something was changed.\nmove|Something was moved. For rules, the order matters.\nrename|Something was renamed.\nset|A value was set.'),
    client: map('Web|Web interface.\nCLI|Command line.'),
    stage: map('before-login|Before the login.\nlogin|During the login.\ntunnel|While building the VPN tunnel.\nconnected|The user is connected.\nhost-info|Security check of the machine.\nlogout|The user disconnected.\nagent-message|Message from the VPN program.'),
    connect_method: map('on-demand|Started by the user.\nuser-logon|Started automatically when the user logged in.\npre-logon|Started before the user logged in.'),
    thr_category: map('spyware|Spyware.\nbrute-force|Many login attempts.\ncode-execution|Attempt to run commands on the target.\nsql-injection|Attempt to manipulate a database.\ninfo-leak|Attempt to read information.\noverflow|Attempt to break a program with too much data.\ndos|Attempt to make a service unavailable.\nbackdoor|Hidden access.\nphishing|Attempt to steal passwords.\nexploit-kit|Automatic attack page.\ncommand-execution|Attempt to run commands on the target.\nprotocol-anomaly|Traffic that does not follow the rules of its protocol.\ndns-c2|Malware control through DNS.\nhacktool|Attack tool.\nwebshell|Remote control page on a web server.\nunknown|Not classified.'),
    offloaded: map('0|No.\n1|Yes.'), actionflags: map('0x0|Not sent to Panorama.\n0x8000000000000000|Sent to Panorama.'),
    flow_type: map('NonProxyTraffic|Normal traffic, not through the web proxy.'),
    tunnel: map('N/A|Not inside a tunnel.\n0|Not inside a tunnel.'),
    proto: map('tcp|TCP.\nudp|UDP.\nicmp|ICMP (ping and network messages).\nhopopt|Protocol number 0.\nesp|ESP (IPsec VPN).\ngre|GRE tunnel.'),
    natsrc: ZERO, natdst: ZERO, natsport: map('0|No port translation.'), natdport: map('0|No port translation.'),
    dg_hier_level_1: NONE, dg_hier_level_2: NONE, dg_hier_level_3: NONE, dg_hier_level_4: NONE,
    tunnelid: NONE, parent_session_id: NONE, assoc_id: NONE, chunks: NONE, chunks_sent: NONE, chunks_received: NONE, http2_connection: NONE, link_change_count: NONE, pcap_id: NONE,
    vsys: map('vsys1|Default virtual firewall.'),
    is_saas_of_app: map('yes|Yes.\nno|No.'), sanctioned_state_of_app: map('yes|Marked as approved.\nno|Not marked as approved. This is the default.'), tunneled_app: map('untunneled|Not carried inside another application.')
  };
  const TRAITS = map(`
used-by-malware|Malware can use this kind of application.
able-to-transfer-file|It can move files.
has-known-vulnerability|Flaws have been found in it before.
tunnel-other-application|It can hide other traffic inside it.
pervasive-use|Very widely used.
prone-to-misuse|Easy to misuse.
evasive-behavior|It tries to get around firewalls.
consume-big-bandwidth|It can use a lot of bandwidth.
is-saas|It is an online service.`);
  const PAN_FLAGS = [
    [0x80000000, 'a packet capture exists'], [0x40000000, 'several network paths were allowed'], [0x20000000, 'the file was sent to WildFire'], [0x10000000, 'a user submitted company credentials'],
    [0x02000000, 'IPv6'], [0x01000000, 'the encrypted traffic was decrypted'], [0x00800000, 'blocked by URL filtering'], [0x00400000, 'address translation (NAT) was used'], [0x00200000, 'the user came from the login page'],
    [0x00100000, 'the application used an unusual port'], [0x00080000, 'the user field holds the proxy address'], [0x00040000, 'proxy transaction'], [0x00008000, 'main web page of the visit'], [0x00002000, 'temporary match on an application dependency'], [0x00000800, 'the answer was forced back through the same interface']
  ];

  const DICT = {
    PROTO, PORTS, SYSLOG, TRAITS, PAN_FLAGS, ORDER, FORTI_ID,
    fortinet: { name: 'FortiGate', fields: FORTI, values: FORTI_V },
    paloalto: { name: 'Palo Alto', fields: PAN, values: PAN_V }
  };
  if (typeof module !== 'undefined') module.exports = DICT; else root.FW_DICT = DICT;
})(this);
