#!/var/ossec/framework/python/bin/python3
# Insere (idempotente) o bloco <integration> do n8n no ossec.conf do
# manager, logo antes de </ossec_config>. Roda DENTRO do container do
# manager (via docker exec). Gerenciado pelo Ansible (roles/wazuh_n8n).
# Imprime "inserted" (mudou) ou "already-present" (no-op).
import sys

OSSEC = "/var/ossec/etc/ossec.conf"


def main():
    name, hook, level = sys.argv[1], sys.argv[2], sys.argv[3]
    s = open(OSSEC).read()
    if "<name>%s</name>" % name in s:
        print("already-present")
        return
    block = (
        "  <integration>\n"
        "    <name>%s</name>\n"
        "    <hook_url>%s</hook_url>\n"
        "    <level>%s</level>\n"
        "    <alert_format>json</alert_format>\n"
        "  </integration>\n"
    ) % (name, hook, level)
    if "</ossec_config>" in s:
        s = s.replace("</ossec_config>", block + "</ossec_config>", 1)
    else:
        s = s + block
    open(OSSEC, "w").write(s)
    print("inserted")


if __name__ == "__main__":
    main()
