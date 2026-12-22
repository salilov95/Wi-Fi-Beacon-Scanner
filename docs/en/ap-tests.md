# AP tests

[Русский](../ru/ap-tests.md) · [Home](../../README.md)

Select a BSSID and open **AP tests**. Expand the panel for wide tables. Copy result includes the visible page and network identifiers. Redact these before sharing.

![Demo AP capabilities](../images/en/ap-tests.png)

| View | Source | Check |
|---|---|---|
| AP capabilities | Latest scan or snapshot | Neighbor Report and BTM bits, MDID, FT AKM and PMF |
| Network audit | BSSIDs sharing an SSID | Configuration differences and global class checks |
| Roaming | Windows sessions and a separate capture | Transition times, returns and ICMP reply gaps |
| Enterprise | Profile XML, ONEX and WLAN-AutoConfig | Configuration and authentication events |
| Protocols | Local PCAP or PCAPNG | Frame evidence and paired messages |

Windows can combine [Beacon and Probe Response data](https://learn.microsoft.com/windows/win32/api/wlanapi/ns-wlanapi-wlan_bss_entry). A dash indicates missing evidence. “No” under MDIE + FT AKM means the combination was absent. Beacon shows raw IE bytes, set RM and Extended Capabilities bits, EDCA parameters, operating class and advertised EIRP limits. Actual transmitter power needs separate measurement.

The audit groups visible networks by raw SSID bytes when available. It isolates hidden BSSIDs. Check domain boundaries and bands before treating a difference as a fault. Channel and width validation covers global 5 GHz classes 115, 118, 121, 124 and 125 at 20 MHz. Country differences refer to the full IE 7 and do not establish regulatory compliance.

## Export a test report

Select a BSSID and click **AP tests → Report · HTML**. Open the saved file in a browser and press Ctrl+P to save a PDF. The report combines all five sections, including rows beyond the visible page. It contains network identifiers. It omits raw event messages, identities, server names and certificate material. Only frames matching network BSSIDs are included even in whole-file mode. Echo metrics cover the entire capture, with numbered flows.

Enterprise uses the log window selected in Windows log. Event 12011 with EAP type 13 starts an attempt. Event 12014 counts as a restart. Events 12012 and 12013 close the attempt as success or failure within five minutes. Matching uses SSID, interface and ConnectionId when available. A new start leaves the previous unmatched attempt incomplete. The mean and nearest-rank P95 cover successful attempts only. 8000 → 8001 measures Windows connection setup through link establishment, excluding IP configuration. If accessible, the Windows build also matches RasTls event 100 for type 13 within ±1 s, only when unique in both directions. This event has no SSID. It cannot prove a particular certificate, PIN delay or a full TLS handshake.

## Two-AP acceptance test

1. Record software versions, both BSSIDs, channels, SSID, client adapter, driver and time. Synchronize client and RADIUS clocks. Save a snapshot, verify the AP inventory and capture both channels concurrently if possible.
2. **Enterprise**. Export a test profile with `netsh wlan export profile name="CORP" folder="."` without requesting clear keys. Load XML up to 1 MiB. Check type 13, credential source, authentication mode, server checks, names and trusted roots against policy. Missing fields are inconclusive. [Windows settings](https://learn.microsoft.com/windows-server/networking/technologies/extensible-authentication-protocol/network-access) depend on OS version.
3. Establish a fresh full EAP-TLS session with the token. Match MAC and time to RADIUS Live Logs. Verify client certificate issuer and serial against the token, Access-Accept, authorization profile and access to a test resource. For a negative test without the token, exclude alternative certificates, caching and TLS resumption. Expect rejection. Never import private keys. ONEX may only expose the EAP type on errors. Log IDs are matched by SSID and session interval with a five-second margin on either side.
4. **11k**. Verify Neighbor Request and Response, neighbor address, class and channel. **11v**. Use the controller's steering option if available. Compare the BTM response with the actual BSSID change. Clients may decline. Matching uses addresses, a token and a ten-second window.
5. **11r**. Check client FT AKM selection, FT Authentication or FT Action, followed by Reassociation with MDIE, FTIE and status 0. Repeat in reverse. Fast timing alone cannot establish FT.
6. **Roaming**. Repeat transitions under test traffic. Mean, maximum and nearest-rank P95 use successful sessions with known durations. A return is two adjacent successful A → B → A transitions starting within 30 seconds. Load a client Ethernet capture with regular IPv4 Echo traffic. Compare gaps with the baseline probe interval. Capture loss can produce missing replies. Gaps are estimates of service continuity.

## Scope

Sessions and logs belong to the running application. A snapshot contains no client history. Demo sessions are synthetic. Imported metadata stays in memory until cleared or reloaded. Changing the selected BSSID retains the import.

PCAP and PCAPNG Enhanced Packet Blocks support Ethernet, raw 802.11 and Radiotap, up to 32 MiB and 300,000 frames. The table shows up to 5,000 events in pages of 100. Other packet blocks are skipped. Class/channel announcements are grouped by BSSID and frame type. Select the entire file for Ethernet EAPOL. Protected frames are not decrypted. ICMP covers the entire capture for the first 128 flows by addresses and ID. Use a separate capture per trial and inspect original frames by number in Wireshark.

## Beacon report for one BSSID

Select a row and open **Beacon → Beacon report · HTML**. The standalone file includes all available fields, including collapsed elements. Jump to the decoded or raw data and use Ctrl+P to save a PDF.

Offsets start at the beginning of the IE block. Each element includes ID, length and payload. Repeated and unknown elements retain their order. Incomplete trailing data is marked separately. Windows may combine Beacon and Probe Response data. Full frames, MAC headers and FCS are unavailable.

Copy the JSON block to a UTF-8 .json file and open it as a snapshot to analyse it again. Check SSID, BSSID, adapter details and raw bytes before sharing.
