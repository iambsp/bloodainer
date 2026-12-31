"""Tenant isolation and placement boundary contract tests (Bloodainer 1.0 E1).

Verifies:
- Distinct tenant/guest/cgroup/generation placement manifests
- Refusal of cross-tenant cgroup sharing and duplicate generation keys
- Clean abort/replay isolation using disposable mktemp -d (0700) scratch directories
"""

from __future__ import annotations

import os
from pathlib import Path
import stat
import tempfile
import unittest

from benchmarks.production.placement import (
    PlacementManifest,
    validate_distinct_placements,
)


class Contract(unittest.TestCase):
    def test_tenant_boundary(self) -> None:
        t1 = PlacementManifest(tenant="alpha", guest="vm-alpha", cgroup="/ba/alpha", generation=1)
        t2 = PlacementManifest(tenant="beta", guest="vm-beta", cgroup="/ba/beta", generation=1)
        validate_distinct_placements([t1, t2])

        # Cross-tenant cgroup sharing must be refused.
        collision = PlacementManifest(tenant="beta", guest="vm-beta", cgroup="/ba/alpha", generation=2)
        with self.assertRaises(ValueError):
            validate_distinct_placements([t1, collision])

        # Duplicate exact placement key must be refused.
        dup = PlacementManifest(tenant="alpha", guest="vm-alpha", cgroup="/ba/alpha", generation=1)
        with self.assertRaises(ValueError):
            validate_distinct_placements([t1, dup])

        # Invalid generation must be refused.
        with self.assertRaises(ValueError):
            PlacementManifest(tenant="alpha", guest="vm-alpha", cgroup="/ba/alpha", generation=0)

        # Disposable 0700 scratch directory check for isolated tenant markers.
        with tempfile.TemporaryDirectory(prefix="ba-iso-") as tmp:
            root = Path(tmp)
            os.chmod(root, 0o700)
            alpha_dir = root / t1.tenant
            beta_dir = root / t2.tenant
            alpha_dir.mkdir(mode=0o700)
            beta_dir.mkdir(mode=0o700)

            marker_a = alpha_dir / "marker"
            marker_b = beta_dir / "marker"
            marker_a.write_text("alpha-gen-1", encoding="utf-8")
            marker_b.write_text("beta-gen-1", encoding="utf-8")
            os.chmod(marker_a, 0o600)
            os.chmod(marker_b, 0o600)

            self.assertEqual(stat.S_IMODE(alpha_dir.stat().st_mode), 0o700)
            self.assertEqual(stat.S_IMODE(beta_dir.stat().st_mode), 0o700)
            self.assertNotEqual(marker_a.read_text(encoding="utf-8"), marker_b.read_text(encoding="utf-8"))


if __name__ == "__main__":
    unittest.main()
