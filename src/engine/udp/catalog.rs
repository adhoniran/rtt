// SPDX-FileCopyrightText: 2027 Adhoniran Gomes
// SPDX-License-Identifier: GPL-3.0-only
// SPDX-FileNotice:
// This program is free software: you can redistribute it and/or modify
// it under the terms of the GNU General Public License as published by
// the Free Software Foundation, version 3 of the License only.
//
// This program is distributed in the hope that it will be useful,
// but WITHOUT ANY WARRANTY; without even the implied warranty of
// MERCHANTABILITY or FITNESS FOR A PARTICULAR PURPOSE. See the
// GNU General Public License for more details.
//
// You should have received a copy of the GNU General Public License
// along with this program. If not, see <https://www.gnu.org/licenses/>.

//! Built-in Layer A UDP presets, Layer B on-demand protocol templates, and Layer C silent-port advisories.

use crate::model::UdpPayloadEncoding;

/// Static metadata for a Layer A safe built-in UDP preset displayed read-only in `Manage UDP Payloads`.
#[derive(Debug, Clone, Copy)]
pub struct UdpBuiltinPresetInfo {
    /// Short lowercase identifier (`[a-z0-9_-]+`) used when cloning into custom profiles.
    pub id: &'static str,
    /// Matched UDP destination port.
    pub port: u16,
    /// Friendly display title.
    pub title: &'static str,
    /// Recommended storage encoding for cloning.
    pub encoding: UdpPayloadEncoding,
    /// Default serialized payload representation.
    pub raw_data: &'static str,
    /// Optional minimum padding length (`Some(1200)` for QUIC).
    pub min_pad_bytes: Option<u16>,
    /// Concise protocol rationale and expected reply note.
    pub description: &'static str,
}

/// Category grouping for Layer B on-demand UDP templates (`Insert Template`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum UdpTemplateCategory {
    /// Network discovery, routing, VPN handshake, and crypto alternatives.
    NetworkVpnAuth,
    /// System administration, storage, backup, remote control, and legacy services.
    AdminLegacyStorage,
    /// OT/industrial ICS protocols, VoIP/telecom, gaming queries, and P2P DHT.
    OtTelecomGames,
}

impl UdpTemplateCategory {
    /// UI section heading shown in the `Insert Template` submenu.
    #[must_use]
    pub const fn label(self) -> &'static str {
        match self {
            Self::NetworkVpnAuth => "Network, VPN & Auth",
            Self::AdminLegacyStorage => "Admin, Storage & Legacy",
            Self::OtTelecomGames => "OT/Industrial, Telecom & Games",
        }
    }

    /// Fixed UI display ordering of all template categories.
    #[must_use]
    pub const fn all() -> [Self; 3] {
        [
            Self::NetworkVpnAuth,
            Self::AdminLegacyStorage,
            Self::OtTelecomGames,
        ]
    }
}

/// On-demand Layer B template offered inside the `Insert Template` menu in `Manage UDP Payloads`.
#[derive(Debug, Clone, Copy)]
pub struct UdpTemplateSpec {
    /// Template group in the UI submenu.
    pub category: UdpTemplateCategory,
    /// Suggested profile identifier `[a-z0-9_-]+`.
    pub id: &'static str,
    /// Typical UDP destination port for this protocol.
    pub default_port: u16,
    /// Human-readable menu caption.
    pub title: &'static str,
    /// Template payload encoding (`Text` or `Hex`).
    pub encoding: UdpPayloadEncoding,
    /// Template payload data string.
    pub raw_data: &'static str,
    /// Optional minimum zero-padding byte count.
    pub min_pad_bytes: Option<u16>,
    /// Usage notes or caveats shown after inserting.
    pub notes: &'static str,
}

/// Returns all Layer A auto-matched built-in presets in ascending port order.
#[must_use]
pub const fn builtin_presets() -> &'static [UdpBuiltinPresetInfo] {
    BUILTIN_PRESETS
}

/// Returns all Layer B templates offered on demand in `Manage UDP Payloads`.
#[must_use]
pub const fn template_library() -> &'static [UdpTemplateSpec] {
    TEMPLATE_LIBRARY
}

/// Layer C heuristic advisory for UDP ports known to remain silent or unidirectional to generic probes.
#[must_use]
pub const fn silent_port_warning(port: u16) -> Option<&'static str> {
    match port {
        9 => Some("Port 9 (Discard) never replies by design (RFC 863); all probes will time out."),
        67 => {
            Some("Port 67 (DHCP) sends replies to UDP port 68 unless Relay Agent (giaddr) is used.")
        }
        88 => Some(
            "Port 88 (Kerberos) may silently drop malformed AS-REQ requests without a valid Realm.",
        ),
        162 => Some("Port 162 (SNMP Trap) is a unidirectional receiver and does not reply."),
        513 => Some("Port 513 (rwhod) generally ignores unicast non-protocol probes."),
        514 => Some(
            "Port 514 (Syslog) is strictly unidirectional (fire-and-forget); servers do not reply.",
        ),
        1645 | 1812 => Some(
            "RADIUS requires an authorized NAS source IP and HMAC-MD5 Message-Authenticator secret (RFC 5997).",
        ),
        2055 | 4739 => Some(
            "Ports 2055/4739 (NetFlow/IPFIX) are passive telemetry collectors and do not acknowledge flows.",
        ),
        3784 => Some("Port 3784 (BFD) ignores packets without a negotiated local discriminator."),
        5355 => Some(
            "Port 5355 (LLMNR) discards unicast queries from non-link/ephemeral ports per RFC 4795 §2.4.",
        ),
        8125 => Some("Port 8125 (StatsD) is a fire-and-forget metrics daemon without replies."),
        51820 => Some(
            "Port 51820 (WireGuard) cryptographically drops unauthenticated/invalid handshake packets silently.",
        ),
        _ => None,
    }
}

pub(super) const BUILTIN_PRESETS: &[UdpBuiltinPresetInfo] = &[
    UdpBuiltinPresetInfo {
        id: "echo",
        port: 7,
        title: "Echo (RFC 862)",
        encoding: UdpPayloadEncoding::Text,
        raw_data: "rtt",
        min_pad_bytes: None,
        description: "Non-empty ASCII echo token; expects exact byte reflection.",
    },
    UdpBuiltinPresetInfo {
        id: "daytime",
        port: 13,
        title: "Daytime (RFC 867)",
        encoding: UdpPayloadEncoding::Hex,
        raw_data: "0a",
        min_pad_bytes: None,
        description: "Triggers readable ASCII timestamp reply from Daytime servers.",
    },
    UdpBuiltinPresetInfo {
        id: "time_rfc868",
        port: 37,
        title: "Time (RFC 868)",
        encoding: UdpPayloadEncoding::Hex,
        raw_data: "00",
        min_pad_bytes: None,
        description: "Triggers 32-bit binary timestamp response (seconds since 1900).",
    },
    UdpBuiltinPresetInfo {
        id: "dns_root_ns",
        port: 53,
        title: "DNS (. NS IN)",
        encoding: UdpPayloadEncoding::Hex,
        raw_data: "12 34 01 00 00 01 00 00 00 00 00 00 00 00 02 00 01",
        min_pad_bytes: None,
        description: "Standard root NS query (RFC 1035); uses dynamic TxID per probe.",
    },
    UdpBuiltinPresetInfo {
        id: "tftp_rrq",
        port: 69,
        title: "TFTP (RRQ Error Probe)",
        encoding: UdpPayloadEncoding::Hex,
        raw_data: "00 01 72 74 74 00 6f 63 74 65 74 00",
        min_pad_bytes: None,
        description: "TFTP RRQ in octet mode for missing file; expects ERROR packet (0x0005).",
    },
    UdpBuiltinPresetInfo {
        id: "sunrpc_null",
        port: 111,
        title: "SunRPC / rpcbind (v2 NULL)",
        encoding: UdpPayloadEncoding::Hex,
        raw_data: "72 fe 1d 13 00 00 00 00 00 00 00 02 00 01 86 a0 00 01 97 7c 00 00 00 00 00 00 00 00 00 00 00 00 00 00 00 00 00 00 00 00",
        min_pad_bytes: None,
        description: "XDR portmapper NULL call (RFC 5531); expects accepted RPC reply.",
    },
    UdpBuiltinPresetInfo {
        id: "ntp_v3",
        port: 123,
        title: "NTPv3 Client (RFC 5905)",
        encoding: UdpPayloadEncoding::Hex,
        raw_data: "1b",
        min_pad_bytes: Some(48),
        description: "48-byte NTP Mode 3 request (0x1b); expects Mode 4 server timestamps.",
    },
    UdpBuiltinPresetInfo {
        id: "netbios_ns",
        port: 137,
        title: "NetBIOS-NS (NBSTAT *)",
        encoding: UdpPayloadEncoding::Hex,
        raw_data: "80 f0 00 10 00 01 00 00 00 00 00 00 20 43 4b 41 41 41 41 41 41 41 41 41 41 41 41 41 41 41 41 41 41 41 41 41 41 41 41 41 41 41 41 41 41 00 00 21 00 01",
        min_pad_bytes: None,
        description: "Wildcard Node Status Request (RFC 1002); returns NetBIOS name table.",
    },
    UdpBuiltinPresetInfo {
        id: "snmpv3_discovery",
        port: 161,
        title: "SNMPv3 Discovery (RFC 3414)",
        encoding: UdpPayloadEncoding::Hex,
        raw_data: "30 3a 02 01 03 30 0f 02 02 4a 69 02 03 00 ff e3 04 01 04 02 01 03 04 10 30 0e 04 00 02 01 00 02 01 00 04 00 04 00 04 00 30 12 04 00 04 00 a0 0c 02 02 37 f0 02 01 00 02 01 00 30 00",
        min_pad_bytes: None,
        description: "Credential-free Discovery (Reportable bit 0x04); expects Report PDU.",
    },
    UdpBuiltinPresetInfo {
        id: "cldap_rootdse",
        port: 389,
        title: "CLDAP RootDSE (AD/Samba)",
        encoding: UdpPayloadEncoding::Hex,
        raw_data: "30 25 02 01 01 63 20 04 00 0a 01 00 0a 01 00 02 01 00 02 01 00 01 01 00 87 0b 6f 62 6a 65 63 74 63 6c 61 73 73 30 00",
        min_pad_bytes: None,
        description: "BER RootDSE SearchRequest (objectClass=*); returns AD domain metadata.",
    },
    UdpBuiltinPresetInfo {
        id: "slpv2_srvrqst",
        port: 427,
        title: "SLPv2 Service Request",
        encoding: UdpPayloadEncoding::Hex,
        raw_data: "02 01 00 00 36 00 00 00 00 00 00 01 00 02 65 6e 00 00 00 15 73 65 72 76 69 63 65 3a 73 65 72 76 69 63 65 2d 61 67 65 6e 74 00 07 64 65 66 61 75 6c 74 00 00 00 00",
        min_pad_bytes: None,
        description: "SLP v2 SrvRqst for service:service-agent (RFC 2608).",
    },
    UdpBuiltinPresetInfo {
        id: "quic_http3",
        port: 443,
        title: "QUIC HTTP/3 GREASE (1200B)",
        encoding: UdpPayloadEncoding::Hex,
        raw_data: "c0 0a 0a 0a 0a 08 01 02 03 04 05 06 07 08 08 08 07 06 05 04 03 02 01 00",
        min_pad_bytes: Some(1200),
        description: "RFC 9000 GREASE Initial padded to 1200B; expects Version Negotiation.",
    },
    UdpBuiltinPresetInfo {
        id: "ipmi_rmcp",
        port: 623,
        title: "IPMI / RMCP ASF Ping",
        encoding: UdpPayloadEncoding::Hex,
        raw_data: "06 00 ff 06 00 00 11 be 80 00 00 00",
        min_pad_bytes: None,
        description: "ASF Presence Ping for BMC/iDRAC/iLO; expects ASF Presence Pong.",
    },
    UdpBuiltinPresetInfo {
        id: "quic_doq",
        port: 853,
        title: "DoQ / QUIC Initial (1200B)",
        encoding: UdpPayloadEncoding::Hex,
        raw_data: "c0 0a 0a 0a 0a 08 01 02 03 04 05 06 07 08 08 08 07 06 05 04 03 02 01 00",
        min_pad_bytes: Some(1200),
        description: "DNS over QUIC Initial GREASE probe padded to 1200B (RFC 9250).",
    },
    UdpBuiltinPresetInfo {
        id: "mssql_browser",
        port: 1434,
        title: "MS-SQL Browser (SSRP)",
        encoding: UdpPayloadEncoding::Hex,
        raw_data: "02",
        min_pad_bytes: None,
        description: "CLNT_UCAST_EX single-byte query returning SQL Server instance list.",
    },
    UdpBuiltinPresetInfo {
        id: "ssdp_msearch",
        port: 1900,
        title: "SSDP / UPnP M-SEARCH",
        encoding: UdpPayloadEncoding::Text,
        raw_data: r#"M-SEARCH * HTTP/1.1\r\nHOST: 239.255.255.250:1900\r\nMAN: "ssdp:discover"\r\nMX: 0\r\nST: ssdp:all\r\n\r\n"#,
        min_pad_bytes: None,
        description: "Unicast SSDP discover with MX: 0 for zero artificial reply delay.",
    },
    UdpBuiltinPresetInfo {
        id: "stun_binding",
        port: 3478,
        title: "STUN Binding Request",
        encoding: UdpPayloadEncoding::Hex,
        raw_data: "00 01 00 00 21 12 a4 42 01 02 03 04 05 06 07 08 09 0a 0b 0c",
        min_pad_bytes: None,
        description: "RFC 5389/8489 Binding Request (20B) using Magic Cookie 0x2112A442.",
    },
    UdpBuiltinPresetInfo {
        id: "iax2_poke",
        port: 4569,
        title: "Asterisk IAX2 POKE",
        encoding: UdpPayloadEncoding::Hex,
        raw_data: "80 00 00 01 00 00 00 00 00 00 06 1e",
        min_pad_bytes: None,
        description: "IAX2 Full Frame POKE (RFC 5456); expects PONG reply.",
    },
    UdpBuiltinPresetInfo {
        id: "sip_options",
        port: 5060,
        title: "SIP OPTIONS (RFC 3261)",
        encoding: UdpPayloadEncoding::Text,
        raw_data: r"OPTIONS sip:nm SIP/2.0\r\nVia: SIP/2.0/UDP 127.0.0.1:5060;branch=z9hG4bK01020304;rport\r\nMax-Forwards: 70\r\nTo: <sip:nm@nm>\r\nFrom: <sip:nm@nm>;tag=01020304\r\nCall-ID: 01020304@rtt\r\nCSeq: 1 OPTIONS\r\nContent-Length: 0\r\n\r\n",
        min_pad_bytes: None,
        description: "Minimal RFC 3261 OPTIONS probe; expects 200 OK / 401 / 404.",
    },
    UdpBuiltinPresetInfo {
        id: "nat_pmp",
        port: 5351,
        title: "NAT-PMP External Addr",
        encoding: UdpPayloadEncoding::Hex,
        raw_data: "00 00",
        min_pad_bytes: None,
        description: "NAT-PMP Public Address Request (RFC 6886).",
    },
    UdpBuiltinPresetInfo {
        id: "mdns_services",
        port: 5353,
        title: "mDNS Unicast PTR (QU)",
        encoding: UdpPayloadEncoding::Hex,
        raw_data: "00 00 00 00 00 01 00 00 00 00 00 00 09 5f 73 65 72 76 69 63 65 73 07 5f 64 6e 73 2d 73 64 04 5f 75 64 70 05 6c 6f 63 61 6c 00 00 0c 80 01",
        min_pad_bytes: None,
        description: "RFC 6762 query for _services._dns-sd._udp.local with QU bit 0x8001.",
    },
    UdpBuiltinPresetInfo {
        id: "coap_core",
        port: 5683,
        title: "CoAP CON GET /.well-known/core",
        encoding: UdpPayloadEncoding::Hex,
        raw_data: "40 01 12 34 bb 2e 77 65 6c 6c 2d 6b 6e 6f 77 6e 04 63 6f 72 65",
        min_pad_bytes: None,
        description: "RFC 7252 Confirmable GET resource discovery; expects 2.05 Content.",
    },
];

const TEMPLATE_LIBRARY: &[UdpTemplateSpec] = &[
    // Network, VPN & Auth
    UdpTemplateSpec {
        category: UdpTemplateCategory::NetworkVpnAuth,
        id: "snmpv2c_public",
        default_port: 161,
        title: "SNMPv2c GetNext (public)",
        encoding: UdpPayloadEncoding::Hex,
        raw_data: "30 29 02 01 01 04 06 70 75 62 6c 69 63 a1 1c 02 04 00 00 00 01 02 01 00 02 01 00 30 0e 30 0c 06 08 2b 06 01 02 01 01 01 00 05 00",
        min_pad_bytes: None,
        notes: "Queries sysDescr.0 using community string 'public'.",
    },
    UdpTemplateSpec {
        category: UdpTemplateCategory::NetworkVpnAuth,
        id: "dns_version_bind",
        default_port: 53,
        title: "DNS version.bind (CH TXT)",
        encoding: UdpPayloadEncoding::Hex,
        raw_data: "12 34 01 00 00 01 00 00 00 00 00 00 07 76 65 72 73 69 6f 6e 04 62 69 6e 64 00 00 10 00 03",
        min_pad_bytes: None,
        notes: "Queries server software banner via CHAOS TXT record.",
    },
    UdpTemplateSpec {
        category: UdpTemplateCategory::NetworkVpnAuth,
        id: "ntpv4_client",
        default_port: 123,
        title: "NTPv4 Client (0x23)",
        encoding: UdpPayloadEncoding::Hex,
        raw_data: "23",
        min_pad_bytes: Some(48),
        notes: "NTP version 4 Mode 3 Client request padded to 48 bytes.",
    },
    UdpTemplateSpec {
        category: UdpTemplateCategory::NetworkVpnAuth,
        id: "pcp_announce",
        default_port: 5351,
        title: "PCP ANNOUNCE (RFC 6887)",
        encoding: UdpPayloadEncoding::Hex,
        raw_data: "02 00",
        min_pad_bytes: Some(24),
        notes: "Port Control Protocol v2 ANNOUNCE header padded to 24 bytes.",
    },
    UdpTemplateSpec {
        category: UdpTemplateCategory::NetworkVpnAuth,
        id: "dtls12_clienthello",
        default_port: 443,
        title: "DTLS 1.2 ClientHello (443/853/5349/5684)",
        encoding: UdpPayloadEncoding::Hex,
        raw_data: "16 fe ff 00 00 00 00 00 00 00 00 00 36 01 00 00 2a 00 00 00 00 00 00 00 2a fe fd 01 02 03 04 05 06 07 08 09 0a 0b 0c 0d 0e 0f 10 11 12 13 14 15 16 17 18 19 1a 1b 1c 1d 1e 1f 20 00 00 00 02 c0 2f 01 00",
        min_pad_bytes: None,
        notes: "67B DTLS 1.2 ClientHello eliciting HelloVerifyRequest or ServerHello.",
    },
    UdpTemplateSpec {
        category: UdpTemplateCategory::NetworkVpnAuth,
        id: "ikev2_sa_init",
        default_port: 500,
        title: "IKEv2 IKE_SA_INIT (UDP/500)",
        encoding: UdpPayloadEncoding::Hex,
        raw_data: "01 02 03 04 05 06 07 08 00 00 00 00 00 00 00 00 21 20 22 08 00 00 00 00 00 00 00 28 00 00 00 0c 00 00 00 08 01 01 00 00",
        min_pad_bytes: None,
        notes: "IKEv2 responder returns NO_PROPOSAL_CHOSEN or INVALID_SYNTAX notify.",
    },
    UdpTemplateSpec {
        category: UdpTemplateCategory::NetworkVpnAuth,
        id: "ikev2_natt_4500",
        default_port: 4500,
        title: "IKEv2 NAT-T Non-ESP (UDP/4500)",
        encoding: UdpPayloadEncoding::Hex,
        raw_data: "00 00 00 00 01 02 03 04 05 06 07 08 00 00 00 00 00 00 00 00 21 20 22 08 00 00 00 00 00 00 00 28 00 00 00 0c 00 00 00 08 01 01 00 00",
        min_pad_bytes: None,
        notes: "Includes mandatory 4-byte 0x00000000 Non-ESP marker per RFC 3948.",
    },
    UdpTemplateSpec {
        category: UdpTemplateCategory::NetworkVpnAuth,
        id: "openvpn_reset",
        default_port: 1194,
        title: "OpenVPN Client Reset V2",
        encoding: UdpPayloadEncoding::Hex,
        raw_data: "38 01 02 03 04 05 06 07 08 00 00 00 00 00",
        min_pad_bytes: None,
        notes: "Responds only if server does NOT enable --tls-auth or --tls-crypt.",
    },
    UdpTemplateSpec {
        category: UdpTemplateCategory::NetworkVpnAuth,
        id: "l2tpv2_sccrq",
        default_port: 1701,
        title: "L2TPv2 Control SCCRQ",
        encoding: UdpPayloadEncoding::Hex,
        raw_data: "c8 02 00 14 00 00 00 00 00 00 00 00 80 08 00 00 00 00 00 01",
        min_pad_bytes: None,
        notes: "L2TPv2 Start-Control-Connection-Request (RFC 2661).",
    },
    UdpTemplateSpec {
        category: UdpTemplateCategory::NetworkVpnAuth,
        id: "capwap_disc",
        default_port: 5246,
        title: "CAPWAP Discovery Request",
        encoding: UdpPayloadEncoding::Hex,
        raw_data: "00 00 00 00 00 01 00 00 00 01 00 01 04 00",
        min_pad_bytes: None,
        notes: "RFC 5415 CAPWAP discovery probe for wireless LAN controllers.",
    },
    UdpTemplateSpec {
        category: UdpTemplateCategory::NetworkVpnAuth,
        id: "ripv2_req",
        default_port: 520,
        title: "RIPv2 Request (RFC 2453)",
        encoding: UdpPayloadEncoding::Hex,
        raw_data: "01 02 00 00 00 00 00 00 00 00 00 00 00 00 00 00 00 00 00 00 00 00 00 10",
        min_pad_bytes: None,
        notes: "Routing table request on routers running RIPv2.",
    },
    // Admin, Storage & Legacy
    UdpTemplateSpec {
        category: UdpTemplateCategory::AdminLegacyStorage,
        id: "nfsv3_null",
        default_port: 2049,
        title: "NFSv3 RPC NULL Call",
        encoding: UdpPayloadEncoding::Hex,
        raw_data: "12 34 56 78 00 00 00 00 00 00 00 02 00 01 86 a3 00 00 00 03 00 00 00 00 00 00 00 00 00 00 00 00 00 00 00 00 00 00 00 00",
        min_pad_bytes: None,
        notes: "ONC-RPC program 100003 v3 procedure 0 NULL probe.",
    },
    UdpTemplateSpec {
        category: UdpTemplateCategory::AdminLegacyStorage,
        id: "ubiquiti_disc",
        default_port: 10001,
        title: "Ubiquiti Discovery v1",
        encoding: UdpPayloadEncoding::Hex,
        raw_data: "01 00 00 00",
        min_pad_bytes: None,
        notes: "UniFi/AirMAX device discovery TLV query.",
    },
    UdpTemplateSpec {
        category: UdpTemplateCategory::AdminLegacyStorage,
        id: "citrix_ica",
        default_port: 1604,
        title: "Citrix ICA Browser",
        encoding: UdpPayloadEncoding::Hex,
        raw_data: "1e 00 01 30 02 fd a8 e3 00 00 00 00 00 00 00 00 00 00 00 00 00 00 00 00 00 00 00 00 00 00",
        min_pad_bytes: None,
        notes: "30B Citrix ICA browser query.",
    },
    UdpTemplateSpec {
        category: UdpTemplateCategory::AdminLegacyStorage,
        id: "ard_status",
        default_port: 3283,
        title: "Apple Remote Desktop",
        encoding: UdpPayloadEncoding::Hex,
        raw_data: "00 14 00 01 03",
        min_pad_bytes: None,
        notes: "ARD net-assistant presence probe.",
    },
    UdpTemplateSpec {
        category: UdpTemplateCategory::AdminLegacyStorage,
        id: "pcanywhere",
        default_port: 5632,
        title: "Symantec pcAnywhere NQ",
        encoding: UdpPayloadEncoding::Text,
        raw_data: "NQ",
        min_pad_bytes: None,
        notes: "Legacy pcAnywhere host status inquiry.",
    },
    UdpTemplateSpec {
        category: UdpTemplateCategory::AdminLegacyStorage,
        id: "xdmcp_query",
        default_port: 177,
        title: "XDMCP Query",
        encoding: UdpPayloadEncoding::Hex,
        raw_data: "00 01 00 02 00 01 00",
        min_pad_bytes: None,
        notes: "X Display Manager Control Protocol Willing inquiry.",
    },
    UdpTemplateSpec {
        category: UdpTemplateCategory::AdminLegacyStorage,
        id: "amanda_noop",
        default_port: 10080,
        title: "Amanda Backup noop",
        encoding: UdpPayloadEncoding::Text,
        raw_data: r"Amanda 2.5 REQ HANDLE 000-00000000 SEQ 0\nSERVICE noop\n\n",
        min_pad_bytes: None,
        notes: "Amanda backup daemon noop service request.",
    },
    UdpTemplateSpec {
        category: UdpTemplateCategory::AdminLegacyStorage,
        id: "ws_discovery",
        default_port: 3702,
        title: "WS-Discovery SOAP Probe",
        encoding: UdpPayloadEncoding::Text,
        raw_data: r#"<?xml version="1.0" encoding="utf-8"?><s:Envelope xmlns:s="http://www.w3.org/2003/05/soap-envelope" xmlns:a="http://schemas.xmlsoap.org/ws/2004/08/addressing" xmlns:d="http://schemas.xmlsoap.org/ws/2005/04/discovery"><s:Header><a:Action>http://schemas.xmlsoap.org/ws/2005/04/discovery/Probe</a:Action><a:MessageID>urn:uuid:00000001-0001-0001-0001-000000000001</a:MessageID><a:To>urn:schemas-xmlsoap-org:ws:2005:04:discovery</a:To></s:Header><s:Body><d:Probe/></s:Body></s:Envelope>"#,
        min_pad_bytes: None,
        notes: "ONVIF cameras, WSD printers, and Windows WS-Discovery responders.",
    },
    UdpTemplateSpec {
        category: UdpTemplateCategory::AdminLegacyStorage,
        id: "memcached_version",
        default_port: 11211,
        title: "Memcached version (UDP)",
        encoding: UdpPayloadEncoding::Hex,
        raw_data: "00 01 00 00 00 01 00 00 76 65 72 73 69 6f 6e 0d 0a",
        min_pad_bytes: None,
        notes: "8B UDP header + version; UDP is disabled by default in Memcached >= 1.5.6.",
    },
    UdpTemplateSpec {
        category: UdpTemplateCategory::AdminLegacyStorage,
        id: "systat_11",
        default_port: 11,
        title: "Systat (RFC 866)",
        encoding: UdpPayloadEncoding::Text,
        raw_data: r"rtt\n",
        min_pad_bytes: None,
        notes: "Legacy service; often filtered on public networks.",
    },
    UdpTemplateSpec {
        category: UdpTemplateCategory::AdminLegacyStorage,
        id: "qotd_17",
        default_port: 17,
        title: "Quote of the Day (RFC 865)",
        encoding: UdpPayloadEncoding::Text,
        raw_data: r"rtt\n",
        min_pad_bytes: None,
        notes: "Returns plain ASCII quote if enabled; commonly blocked for amplification.",
    },
    UdpTemplateSpec {
        category: UdpTemplateCategory::AdminLegacyStorage,
        id: "chargen_19",
        default_port: 19,
        title: "Chargen (RFC 864)",
        encoding: UdpPayloadEncoding::Text,
        raw_data: r"rtt\n",
        min_pad_bytes: None,
        notes: "Returns ASCII pattern; rarely enabled outside isolated labs.",
    },
    // OT / Industrial, Telecom & Games
    UdpTemplateSpec {
        category: UdpTemplateCategory::OtTelecomGames,
        id: "gtpv1_echo",
        default_port: 2123,
        title: "GTPv1 Echo Request (2123/2152)",
        encoding: UdpPayloadEncoding::Hex,
        raw_data: "32 01 00 04 00 00 00 00 00 00 00 00",
        min_pad_bytes: None,
        notes: "3GPP GPRS Tunneling Protocol keepalive (GTP-C 2123 / GTP-U 2152).",
    },
    UdpTemplateSpec {
        category: UdpTemplateCategory::OtTelecomGames,
        id: "bacnet_whois",
        default_port: 47808,
        title: "BACnet/IP Who-Is (0xBAC0)",
        encoding: UdpPayloadEncoding::Hex,
        raw_data: "81 0a 00 0c 01 20 ff ff 00 ff 10 08",
        min_pad_bytes: None,
        notes: "Building automation BMS controllers returning I-Am frames.",
    },
    UdpTemplateSpec {
        category: UdpTemplateCategory::OtTelecomGames,
        id: "ethernetip_ident",
        default_port: 44818,
        title: "EtherNet/IP ListIdentity",
        encoding: UdpPayloadEncoding::Hex,
        raw_data: "63 00",
        min_pad_bytes: Some(24),
        notes: "CIP/Rockwell PLC ListIdentity encapsulation command (24B).",
    },
    UdpTemplateSpec {
        category: UdpTemplateCategory::OtTelecomGames,
        id: "knxnet_desc",
        default_port: 3671,
        title: "KNXnet/IP DESCRIPTION_REQUEST",
        encoding: UdpPayloadEncoding::Hex,
        raw_data: "06 10 02 03 00 0e 08 01 00 00 00 00 00 00",
        min_pad_bytes: None,
        notes: "KNX automation IP router capability query.",
    },
    UdpTemplateSpec {
        category: UdpTemplateCategory::OtTelecomGames,
        id: "mumble_ping",
        default_port: 64738,
        title: "Mumble Server Ping",
        encoding: UdpPayloadEncoding::Hex,
        raw_data: "00 00 00 00 01 02 03 04 05 06 07 08",
        min_pad_bytes: None,
        notes: "Returns 24B Mumble version, user count, and slot status.",
    },
    UdpTemplateSpec {
        category: UdpTemplateCategory::OtTelecomGames,
        id: "ts3_init",
        default_port: 9987,
        title: "TeamSpeak 3 Init",
        encoding: UdpPayloadEncoding::Hex,
        raw_data: "54 53 33 49 4e 49 54 31 00 65 00 00 88 05 e9 b5 01 00 00 00 00 00 00 00 00 00 00 00 00 00 00 00 00 00",
        min_pad_bytes: None,
        notes: "TeamSpeak 3 TS3INIT1 handshake initiation.",
    },
    UdpTemplateSpec {
        category: UdpTemplateCategory::OtTelecomGames,
        id: "source_a2s_info",
        default_port: 27015,
        title: "Source Engine A2S_INFO",
        encoding: UdpPayloadEncoding::Hex,
        raw_data: "ff ff ff ff 54 53 6f 75 72 63 65 20 45 6e 67 69 6e 65 20 51 75 65 72 79 00",
        min_pad_bytes: None,
        notes: "Valve/Source/Steam game server query.",
    },
    UdpTemplateSpec {
        category: UdpTemplateCategory::OtTelecomGames,
        id: "minecraft_raknet",
        default_port: 19132,
        title: "Minecraft Bedrock (RakNet)",
        encoding: UdpPayloadEncoding::Hex,
        raw_data: "01 00 00 00 00 00 00 00 01 00 ff ff 00 fe fe fe fe fd fd fd fd 12 34 56 78 00 00 00 00 00 00 00 01",
        min_pad_bytes: None,
        notes: "RakNet Unconnected Ping returning Bedrock MOTD string.",
    },
    UdpTemplateSpec {
        category: UdpTemplateCategory::OtTelecomGames,
        id: "quake3_status",
        default_port: 27960,
        title: "Quake 3 getstatus",
        encoding: UdpPayloadEncoding::Hex,
        raw_data: "ff ff ff ff 67 65 74 73 74 61 74 75 73",
        min_pad_bytes: None,
        notes: "idTech / Quake3 / Call of Duty legacy server status inquiry.",
    },
    UdpTemplateSpec {
        category: UdpTemplateCategory::OtTelecomGames,
        id: "bittorrent_dht",
        default_port: 6881,
        title: "BitTorrent DHT ping",
        encoding: UdpPayloadEncoding::Text,
        raw_data: "d1:ad2:id20:rtt00000000000000000e1:q4:ping1:t2:aa1:y1:qe",
        min_pad_bytes: None,
        notes: "KRPC Bencode ping query (53B).",
    },
];
