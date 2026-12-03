import unittest
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parents[2]
KEYRING = REPO_ROOT / "controller" / "files" / "rex-archive-keyring.gpg"
CONTROLLER_MAIN = (
    REPO_ROOT / "controller" / "roles" / "controller-baseline" / "tasks" / "main.yml"
)
CONTROLLER_REX = (
    REPO_ROOT / "controller" / "roles" / "controller-baseline" / "tasks" / "rex.yml"
)
PROXMOX_MAIN = (
    REPO_ROOT
    / "controller"
    / "proxmox"
    / "roles"
    / "proxmox-baseline"
    / "tasks"
    / "main.yml"
)
PROXMOX_REX = (
    REPO_ROOT
    / "controller"
    / "proxmox"
    / "roles"
    / "proxmox-baseline"
    / "tasks"
    / "rex.yml"
)


class RexBaselineContractTests(unittest.TestCase):
    def test_vendored_keyring_exists(self):
        self.assertTrue(KEYRING.is_file(), f"missing vendored Rex keyring: {KEYRING}")
        self.assertGreater(KEYRING.stat().st_size, 1000)

    def test_controller_baseline_includes_and_configures_rex(self):
        main_text = CONTROLLER_MAIN.read_text()
        self.assertIn("include_tasks: rex.yml", main_text)
        self.assertLess(
            main_text.index("include_tasks: rex.yml"),
            main_text.index("include_tasks: log2ram.yml"),
        )

        rex_text = CONTROLLER_REX.read_text()
        self.assertIn("files/rex-archive-keyring.gpg", rex_text)
        self.assertIn("URIs: https://pkgs.superlogical.com/rex/apt", rex_text)
        self.assertIn("Architectures: arm64", rex_text)
        self.assertIn("Pin: origin pkgs.superlogical.com", rex_text)
        self.assertIn("Pin-Priority: 1001", rex_text)
        self.assertIn("Pin-Priority: -1", rex_text)
        self.assertIn("loginctl enable-linger {{ controller_operator_user }}", rex_text)
        self.assertIn("10-tailscale.conf", rex_text)
        self.assertIn(
            "ExecStart=/usr/bin/rex server run --log-format text --tailscale", rex_text
        )
        self.assertIn("- rex.socket", rex_text)
        self.assertIn("- rex.service", rex_text)

    def test_proxmox_baseline_includes_and_configures_rex(self):
        main_text = PROXMOX_MAIN.read_text()
        self.assertIn("include_tasks: rex.yml", main_text)

        rex_text = PROXMOX_REX.read_text()
        self.assertIn("../files/rex-archive-keyring.gpg", rex_text)
        self.assertIn("URIs: https://pkgs.superlogical.com/rex/apt", rex_text)
        self.assertIn("Architectures: amd64", rex_text)
        self.assertIn("Pin: origin pkgs.superlogical.com", rex_text)
        self.assertIn("Pin-Priority: 1001", rex_text)
        self.assertIn("Pin-Priority: -1", rex_text)
        self.assertIn("loginctl enable-linger root", rex_text)
        self.assertIn("10-tailscale.conf", rex_text)
        self.assertIn(
            "ExecStart=/usr/bin/rex server run --log-format text --tailscale", rex_text
        )
        self.assertIn("- rex.socket", rex_text)
        self.assertIn("- rex.service", rex_text)


if __name__ == "__main__":
    unittest.main()
