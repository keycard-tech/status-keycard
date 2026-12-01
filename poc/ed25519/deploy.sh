#!/bin/sh
#
# Loads the probe package and creates its instance on the card, replacing whatever is there.
#
# gp's --install would do a plain INSTALL, which this card refuses: what works is LOAD followed by
# --create, which sends INSTALL [for install] for an already loaded package. The GP key is read
# from the environment the same way keycard-cli reads it.
set -eu

here=$(cd "$(dirname "$0")" && pwd)
cap=$here/build/im/status/keycard/edpoc/javacard/edpoc.cap
gp=${GP_JAR:-$here/build/gp.jar}
java=${JAVA_HOME:?a JDK 11 is needed, and JAVA_HOME is how this script finds it}/bin/java
package_aid=A0000008040009
applet_aid=A000000804000901

[ -f "$gp" ] || curl -sfL -o "$gp" https://github.com/martinpaljak/GlobalPlatformPro/releases/latest/download/gp.jar

"$java" -jar "$gp" --delete "$applet_aid" --key "$KEYCARD_GP_MAC_KEY" || true
"$java" -jar "$gp" --delete "$package_aid" --key "$KEYCARD_GP_MAC_KEY" || true
"$java" -jar "$gp" --load "$cap" --key "$KEYCARD_GP_MAC_KEY"
"$java" -jar "$gp" --create "$applet_aid" --applet "$applet_aid" --package "$package_aid" --key "$KEYCARD_GP_MAC_KEY"
python3 "$here/probe.py"
