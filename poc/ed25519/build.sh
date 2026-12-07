#!/bin/sh
#
# Builds the Ed25519 probe applet against the Oracle Java Card SDK and the exported
# im.status.keycard.math package. Kept separate from the Gradle build because the
# fidesmo plugin supports exactly one cap block per project, so a second CAP cannot share it.
#
# Requires JAVA_HOME pointing at JDK 11 and the JavaCard SDK, JC_SDK over the sdks/ submodule if that is
# not where it lives. The JDK 11 javac is used with
# -source/-target 1.6, which is what the Gradle build does too.
#
# The SDK is the 3.1 kit rather than the 3.0.4 one the Gradle build uses, so that the one export
# file format both math builds emit is readable. -target 3.0.5 keeps the CAP loadable on the 3.0.5
# runtimes these cards have.
set -eu

here=$(cd "$(dirname "$0")" && pwd)
sdk=${JC_SDK:-"$here/../../sdks/jc310b43_kit"}
api=$sdk/lib/api_classic-3.0.5.jar
exportpath="$sdk/api_export_files_3.0.5:$here/../../keycard-math"
package_aid=0xA0:0x00:0x00:0x08:0x04:0x00:0x09
applet_aid=0xA0:0x00:0x00:0x08:0x04:0x00:0x09:0x01
classes=$here/build/classes

rm -rf "$here/build"
mkdir -p "$classes"

# The converter looks export files up by package directory, so the .exp has to be reachable as a file
# under a directory on -exportpath; javac still wants the jar. keycard-math keeps its .exp loose in
# the tree, which is already the layout the converter wants, so that directory goes straight on the
# export path. Its jar holds only the classes, for javac.
BOOTCP="$api:$here/../../keycard-math/keycard-math.jar"

cd "$here"

"$JAVA_HOME/bin/javac" -source 1.6 -target 1.6 -bootclasspath "$BOOTCP" \
  -nowarn -d "$classes" $(find "$here/src" -name '*.java')

"$JAVA_HOME/bin/java" -Djc.home="$sdk" -cp "$sdk/lib/*" com.sun.javacard.converter.Main \
  -classdir "$classes" \
  -exportpath "$exportpath" \
  -out CAP \
  -target 3.0.5 \
  -applet "$applet_aid" im.status.keycard.edpoc.EdPocApplet \
  -d "$here/build" \
  im.status.keycard.edpoc "$package_aid" 1.0

cap=$here/build/im/status/keycard/edpoc/javacard/edpoc.cap

echo
echo "built $cap"
echo "install it with (the package must be loaded first, see README):"
echo "  java -jar gp.jar --load $cap --key \$KEYCARD_GP_MAC_KEY"
echo "  java -jar gp.jar --create 0x$applet_aid --applet 0x$applet_aid --package 0x$package_aid --key \$KEYCARD_GP_MAC_KEY"
