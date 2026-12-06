#!/bin/sh
set -eu

if [ "$#" -gt 0 ]; then
    exec scanner "$@"
fi

fixture=$(mktemp -d)
trap 'rm -rf "$fixture"' EXIT
git -C "$fixture" init -q
cat > "$fixture/example.go" <<'GO'
package fixture

import "crypto/aes"

func example() {
    _, _ = aes.NewCipher([]byte("synthetic-example"))
}
GO
cat > "$fixture/example.py" <<'PYTHON'
import hashlib
hashlib.sha256(b"synthetic-example")
PYTHON
printf 'cryptography==42.0.0\n' > "$fixture/requirements.txt"
cat > "$fixture/pom.xml" <<'POM'
<project>
  <dependencies>
    <dependency>
      <groupId>org.bouncycastle</groupId>
      <artifactId>bcprov-jdk18on</artifactId>
    </dependency>
  </dependencies>
</project>
POM
cat > "$fixture/Fixture.java" <<'JAVA'
import javax.crypto.Cipher;
class Fixture {
    static { if (true) throw new RuntimeException("synthetic-source-marker"); }
    void example() throws Exception { Cipher.getInstance("AES/GCM/NoPadding"); }
}
JAVA
cat > "$fixture/pyproject.toml" <<'TOML'
[project]
dependencies = ["PyNaCl>=1.0"]
TOML
cat > "$fixture/build.gradle" <<'GRADLE'
dependencies {
    testImplementation("com.google.crypto.tink:tink:1.1")
}
GRADLE
printf 'module fixture.invalid\nrequire golang.org/x/crypto v0.48.0\n' > "$fixture/go.mod"
printf 'ssl_protocols TLSv1.3;\n' > "$fixture/nginx.conf"
git -C "$fixture" add .
git -C "$fixture" -c core.hooksPath=/dev/null -c commit.gpgsign=false -c user.name=Fixture -c user.email=fixture@example.invalid commit -qm fixture
scanner -repo "$fixture" -commit "$(git -C "$fixture" rev-parse HEAD)"
