BETA VERSION - UNTESTED

CoreL0ck - OpenWrt IoT Hardening Script
======================================

Overview
CoreL0ck is a one-and-done hardening utility for OpenWrt-based IoT devices.  
It automates best-practice security configurations including:

- Backing up system configs before changes.
- Enforcing SSH key-only access.
- Disabling insecure services (Telnet, FTP, plain HTTP).
- Enabling LuCI HTTPS with TLS.
- Applying a default-deny firewall policy on WAN.
- Restricting admin access to LAN or a defined CIDR.
- Hardening wireless (WPA2/WPA3, WPS disabled).
- Kernel/sysctl tweaks for network security.
- DNS configuration with trusted resolvers & DNSSEC.
- Integrity baseline creation of critical configs.
- Generating a final hardening report and restore helper.

CoreL0ck is designed for methodical, safe application with rollback support.

Usage
1. Copy corel0ck.sh to your OpenWrt device (e.g., /root/).  
2. Run as root: sh corel0ck.sh
3. Review the generated report in /root/hardening-report-<timestamp>.txt.  
4. If needed, restore using /root/hardening-restore.sh.  

Optional environment variables:
- ROLE (router|ap|sensor) → default = router  
- ADMIN_CIDR (e.g., 192.168.1.0/24 or "lan") → default = lan  

Example:  
ROLE=ap ADMIN_CIDR=192.168.1.0/24 sh corelock.sh

Requirements
- OpenWrt 19.07+ or 21.xx (tested)  
- Root access.
- uci, opkg, tar, logger, and (optionally) openssl for TLS certs  

Legal Disclaimer
This software is provided "AS IS" without any warranty, express or implied.  
By using CoreLock you agree that:

- You are solely responsible for any damage, disruption, or data loss caused by running this script.  
- The authors and contributors accept no liability for device malfunction, misconfiguration, or loss of connectivity.  
- This tool modifies system configuration files; improper use may render a device inaccessible.  
- Always test in a safe environment before deploying to production systems.  
- By running CoreLock you acknowledge these risks and take full responsibility.  

If you do not agree, do not use this software.
