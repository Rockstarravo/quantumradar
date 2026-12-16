package inventory

import "testing"

func TestBundledUpgradeDirection(t *testing.T) {
	const old = "sha256:e120752a412b8aea53c1d35fde9f5071fbd8cbb4824e291c9856ded3081615a9"
	const next = "sha256:803f25ff53e1dc7c0669b5e47ec00005790a3d552dc351e46fbc49254b5e2587"
	if !bundledUpgrade(old, "1", next, "1") || bundledUpgrade(next, "1", old, "1") ||
		bundledUpgrade(old, "2", next, "1") || bundledUpgrade(old, "1", next, "2") {
		t.Fatal("unexpected bundled upgrade path")
	}
}
