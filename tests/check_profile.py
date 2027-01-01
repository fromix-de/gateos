"""Static checks only. Never invoke the installer on the development host."""
import base64
import re
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
RAM = ROOT / "ramdisk/gateos"
PROFILES_DIR = ROOT / "profiles"
PROFILE = PROFILES_DIR / "patchgate"
PROFILES = sorted(p.parent for p in (ROOT / "profiles").glob("*/extension.conf"))


def read(path):
    return path.read_text(encoding="utf-8")


class Profiles(unittest.TestCase):
    def test_summary_separates_dns_domains(self):
        setup = read(RAM / "setup")
        for index in (0, 1):
            key = f"T_SYS_DNS_RDOMAIN{index}"
            self.assertIn(f'summary_line {10+index} "${key}" "$SYS_DNS_RDOMAIN{index}"', setup)
            for language in ("de", "en"):
                fields = dict(re.findall(r"^(T_\w+)='(.*)'$", read(RAM / ("text." + language)), re.M))
                self.assertLess(len(fields[key]), 24)
                self.assertLessEqual(len(fields["T_ERR_ACL"]), 72)
        self.assertIn("$((IW - 24))", setup)
        self.assertNotIn("T_SUM_DNS_BOTH", setup)

    def test_gatectl_is_binary_copy(self):
        body = read(ROOT / "build/build.sh").split("stage_system() {", 1)[1]
        body = body.split("_f=gatectl", 1)[1]
        body = body.split("install_dir", 1)[0]
        self.assertIn('sha256 -C "$_f.sha256" "$_f"', body)
        self.assertNotIn("install_file", body)
        self.assertIn('cmp "$BUNDLES/$_f" "$1/usr/local/sbin/$_f"', body)

    def test_update_keys(self):
        # A version without the keys for updates must not be built.
        body = read(ROOT / "build/build.sh").split("# Public keys of the signed updates", 1)[1].split("done", 1)[0]
        self.assertIn('"$REPO/keys/fromix-gateos-1.pub"', body)
        self.assertIn("exit 1", body)
        comment, key = read(ROOT / "keys/fromix-gateos-1.pub").splitlines()
        self.assertEqual(comment, "untrusted comment: signify public key")
        raw = base64.b64decode(key, validate=True)
        self.assertEqual((len(raw), raw[:2]), (42, b"Ed"))

    def test_service_dns_preview_matches_installer(self):
        # Compare the fixed declarations without executing the installer.
        config = read(ROOT / "system/usr/local/sbin/gateos-config")
        block = config.split("unbound_conf() {", 1)[1].split("\n}", 1)[0]
        lines = re.findall(r'^\s*print "([^\n]*)"$', block, re.M)
        profile = [s.strip().replace(r'\"', '"').replace("$1", "1")
                   for s in lines if s.strip()]
        self.assertEqual(profile.pop(), "forward-addr: $_server")
        source = read(ROOT / "internal/ctl/dns/profile.go")
        expected = source.split("const staticProfile = `", 1)[1].split("`", 1)[0]
        # Both write one of the two lines, depending on the servers.
        self.assertEqual([s for s in profile if s.startswith("do-ip6")], ["do-ip6: yes", "do-ip6: no"])
        profile.remove("do-ip6: no")
        self.assertEqual(profile, expected.replace("%s", "yes").replace("%d", "1").splitlines())

    def test_role_help_and_summary(self):
        setup = read(RAM / "setup")
        for lang in ("de", "en"):
            labels = dict(re.findall(r"^(T_\w+)='([^']*)'$", read(RAM / ("text." + lang)), re.M))
            legend = []
            for key in ("T_NET_ROLES1", "T_NET_ROLES2", "T_NET_ROLES3"):
                self.assertIn("$" + key, setup)
                self.assertLessEqual(len(labels[key]), 72)
                legend.append(labels[key])
            for role in ("MGMT", "INT", "EXT", "SVC", "ALL", "NONE"):
                name = labels["T_ROLE_" + role]
                self.assertIn(name + ":", " ".join(legend))
                self.assertLess(len(name), 13)
            self.assertLessEqual(len(labels["T_KEYS_FORM"]), 78)
        self.assertNotIn("T_EXT_TITLE", setup)
        self.assertNotIn("extensions_titles", setup)

    def test_written_before_complete(self):
        run = read(RAM / "setup").split("run_install() {", 1)[1].split("\n}", 1)[0]
        steps = [run.index(s) for s in ("system_configure", "system_flush", "T_INST_DONE")]
        self.assertEqual(steps, sorted(steps))

    def test_access_notes_keep_their_row(self):
        # In a pipe, ksh loses the row and the permitted sources overwrite the notes.
        self.assertNotIn("access_notes |", read(RAM / "access.sh"))

    def test_initial_configuration_only(self):
        install = read(RAM / "install.sh")
        config = read(ROOT / "system/usr/local/sbin/gateos-config").split("main() {", 1)[1]
        for action in ("install", "render"):
            self.assertIn("GATEOS_INSTALLING=yes chroot $TARGET "
                          "/usr/local/sbin/gateos-config " + action, install)
        guard = config.index('[[ ${GATEOS_INSTALLING:-} == yes ]] || {')
        self.assertIn("return 1", config[guard:config.index("load && install_system")])
        self.assertNotRegex(config, r"(?m)^\s*(reload|keys|pair)\)")

    def test_password_hash_leaves_system_conf(self):
        config = read(ROOT / "system/usr/local/sbin/gateos-config")
        accounts = config.split("install_accounts() {", 1)[1].split("\n}", 1)[0]
        self.assertLess(accounts.index("useradd"), accounts.index("set_line $ETC/system.conf '^ADMIN_HASH='"))
        self.assertIn('[[ -n ${ADMIN_HASH:-} ]] || fail', accounts)
        # The steps after it must accept the file without the hash.
        self.assertIn("[[ -z ${ADMIN_HASH:-} ||",
                      read(ROOT / "system/usr/local/libexec/gateos/lib.sh"))

    def test_profiles_complete(self):
        self.assertIn("gateos", [p.name for p in PROFILES])
        for profile in PROFILES:
            with self.subTest(profile=profile.name):
                self.assertTrue((profile / f"templates/etc/pf.d/{profile.name}.conf").is_file())
                product = profile.name != "gateos"
                self.assertEqual((profile / "install").is_file(), product)
                if product:
                    self.assertIn(f"BUNDLE={profile.name}-openbsd-amd64", read(profile / "install"))
        # Only the profiles know a product.
        for path in [ROOT / "build/build.sh", *RAM.glob("*"), *(ROOT / "system").rglob("*")]:
            if path.is_file():
                self.assertNotRegex(read(path).lower(), "patchgate|sysloggate", path.name)

    def test_one_profile_per_medium(self):
        build = read(ROOT / "build/build.sh")
        self.assertIn("PRODUCT=${PRODUCT:-gateos}\n", build)
        self.assertIn('bundle_verify "$_bundle" || return 1', build)
        self.assertIn('$EXTENSIONS == "${EXTENSION_NAME[0]}" ]] || return 1',
                      read(RAM / "extensions.sh"))

    def test_dialog(self):
        setup = read(RAM / "setup")
        self.assertEqual(re.findall(r"^\s*MODE=(\S+)", setup, re.M),
                         ["single", "second", "single"])
        seq = setup.split("sequence() {", 1)[1].split("STEPS=", 1)[0]
        first, mode, roles, second, single = [
            [w for w in part.split() if not w.startswith("$")]
            for part in re.findall(r"set -A SEQ -- ((?:[^\n\\]|\\\n)*)",
                                   seq.replace("\\\n", " "))]
        self.assertEqual(first, ["choose_language", "show_hardware", "choose_disk"])
        self.assertEqual(mode, ["choose_mode"])
        self.assertEqual(roles, ["assign_roles"])
        self.assertEqual(second, ["configure_join", "show_summary"])
        self.assertEqual(single, ["configure_addresses", "configure_system",
                                  "configure_admin", "configure_access", "show_summary"])
        steps = first + mode + roles + second + single
        scripts = [setup]
        for name in re.findall(r"^\. \$GATEOS/(\S+)", setup, re.M):
            folder = ROOT / "system/usr/local/libexec/gateos" if name == "lib.sh" else RAM
            scripts.append(read(folder / name))
        for step in steps:
            self.assertIn(step + "() {", "\n".join(scripts))

    def test_texts_complete_and_fit(self):
        scripts = "\n".join(read(path) for path in RAM.glob("*")
                             if not path.name.startswith("text."))
        used = set(re.findall(r"\$\{?(T_[A-Z0-9_]+)", scripts))
        used -= {"T_HEADER", "T_PHASE_"}
        for language in ("de", "en"):
            with self.subTest(language=language):
                fields = dict(re.findall(r"^(T_\w+)='(.*)'$",
                                         read(RAM / ("text." + language)), re.M))
                self.assertEqual(sorted(used - fields.keys()), [])
                for key, value in fields.items():
                    if key.startswith(("T_KEYS_", "T_HEADER")):
                        continue
                    self.assertLessEqual(len(value.replace("%1", "x" * 10)
                                             .replace("%2", "x" * 10)), 80, key)
                    if "%" not in value:
                        self.assertLessEqual(len(value), 72, key)

    def test_access_notes_fingerprint_and_reboot(self):
        access = read(ROOT / "system/usr/local/sbin/gateos-access")
        self.assertIn("access_certificates", access)
        self.assertIn("reboot_notes", access)
        for language in ("de", "en"):
            for name in ("patchgate", "sysloggate"):
                self.assertIn(f"@CERT_SHA256:/var/db/{name}/webui.crt@",
                              read(PROFILES_DIR / name / ("access." + language)))
            self.assertTrue((ROOT / "system/etc/gateos" / ("reboot." + language)).is_file())
        self.assertIn('"$_src"/etc/gateos/reboot.*', read(ROOT / "build/build.sh"))

    def test_console_encoding(self):
        for path in [*RAM.glob("*"), *(f for p in PROFILES for f in p.glob("*") if f.is_file())]:
            with self.subTest(path=path.name):
                text = re.sub(r"^[ \t]*#(?:\s.*)?$", "", read(path), flags=re.M)
                text.encode("latin-1")

    def test_appliance_inventory(self):
        for name in ("patchgate", "sysloggate"):
            head = read(PROFILES_DIR / name / "install").split("ksh $HERE/$BUNDLE/install.sh")[0]
            self.assertIn(name.upper() + "_SYSTEM=yes", head)
        config = read(ROOT / "system/usr/local/sbin/gateos-config")
        self.assertIn("'/usr/local/sbin/gatectl boot'", config)

    def test_service_ports(self):
        pf = read(PROFILE / "templates/etc/pf.d/patchgate.conf")
        install = read(PROFILE / "install")
        for key, acl in (("WEB_PORT", "MGMT_ACL"), ("PROXY_PORT", "PATCHGATE_ACL")):
            port = re.search(rf"^{key}=(\d+)$", install, re.M).group(1)
            self.assertRegex(pf, rf"@{acl}@.* port {port}\b")
        pf = read(PROFILES_DIR / "sysloggate/templates/etc/pf.d/sysloggate.conf")
        port = re.search(r"^WEB_PORT=(\d+)$", read(PROFILES_DIR / "sysloggate/install"), re.M).group(1)
        self.assertRegex(pf, rf"@MGMT_ACL@.* port {port}\b")


if __name__ == "__main__":
    unittest.main()
