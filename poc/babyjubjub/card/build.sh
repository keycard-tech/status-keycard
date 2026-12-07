#!/bin/sh
#
# Builds the Baby Jubjub probe (im.status.keycard.bjjpoc) against the Oracle Java Card SDK and the
# exported im.status.keycard.math package. Same shape as poc/ed25519/build.sh, separate because a CAP
# holds one package and the point of this one is that it gets its own memory: the ed25519 applet has
# 247 bytes of transient heap left, which is not enough for the Poseidon table.
#
# Requires JAVA_HOME pointing at JDK 11 and the JavaCard SDK, JC_SDK over the sdks/ submodule if that
# is not where it lives.
set -eu

here=$(cd "$(dirname "$0")" && pwd)
sdk=${JC_SDK:-"$here/../../../sdks/jc310b43_kit"}
api=$sdk/lib/api_classic-3.0.5.jar
exportpath="$sdk/api_export_files_3.0.5:$here/../../../keycard-math"
package_aid=0xA0:0x00:0x00:0x08:0x04:0x00:0x0B
applet_aid=0xA0:0x00:0x00:0x08:0x04:0x00:0x0B:0x01
classes=$here/build/classes

rm -rf "$here/build"
mkdir -p "$classes"

cd "$here"

"$JAVA_HOME/bin/javac" -source 1.6 -target 1.6 -bootclasspath "$api:$here/../../../keycard-math/keycard-math.jar" \
  -nowarn -d "$classes" $(find "$here/src" -name '*.java')

"$JAVA_HOME/bin/java" -Djc.home="$sdk" -cp "$sdk/lib/*" com.sun.javacard.converter.Main \
  -classdir "$classes" \
  -exportpath "$exportpath" \
  -out CAP \
  -target 3.0.5 \
  -applet "$applet_aid" im.status.keycard.bjjpoc.BjjPocApplet \
  -d "$here/build" \
  im.status.keycard.bjjpoc "$package_aid" 1.0

cap=$here/build/im/status/keycard/bjjpoc/javacard/bjjpoc.cap

echo
echo "built $cap"
echo "install it with:"
echo "  java -jar gp.jar --load $cap --key \$KEYCARD_GP_MAC_KEY"
echo "  java -jar gp.jar --create 0x$applet_aid --applet 0x$applet_aid --package 0x$package_aid --key \$KEYCARD_GP_MAC_KEY"
