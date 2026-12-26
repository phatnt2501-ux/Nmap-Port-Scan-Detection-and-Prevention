-- =============================================================================
-- snort-lab.lua : DOAN CAU HINH THEM VAO CUOI /etc/snort/snort.lua (Snort 3)
-- (Lua gan bien toan cuc, nen khai bao lai o cuoi file se de len gia tri cu.)
--
-- Chay thu (IDS):
--   sudo snort -c /etc/snort/snort.lua -R /etc/snort/rules/local.rules \
--        -i eth1 -A alert_fast -l /var/log/snort -k none
-- Neu "snort -c ... " khong kem -i/-r thi Snort chi kiem tra cau hinh roi thoat.
-- =============================================================================

HOME_NET     = '10.0.2.0/24'
EXTERNAL_NET = '!' .. HOME_NET

ips =
{
    enable_builtin_rules = true,          -- bat rule noi bo cua inspector port_scan (gid 122)
    variables = default_variables,
}

-- Inspector port_scan co san: dung de SO SANH voi rule tu viet
port_scan =
{
    protos      = 'all',
    scan_types  = 'all',
    sense_level = 'medium',               -- low | medium | high
}

alert_fast = { file = true, packet = false }
