#!/bin/sh
# Builds client0.apk to client5.apk with the Android SDK's own tools.
#
# build.sh <sdk> <ca.pem> <out>, all absolute: sdk holds build-tools and platforms, ca.pem is the
# lab CA the app trusts, and out gets the packages and what they are built from.
# JAVA_HOME is a JDK 17.
set -e
SDK=$1 CA=$2 OUT=$3
cd "$(dirname "$0")"
BT="$SDK/build-tools/36.1.0" JAR="$SDK/platforms/android-36/android.jar"
export PATH="$JAVA_HOME/bin:$PATH"
M=https://repo1.maven.org/maven2
JARS="com/squareup/okhttp3/okhttp-android/5.5.1/okhttp-android-5.5.1.aar
com/squareup/okio/okio-jvm/3.18.1/okio-jvm-3.18.1.jar
org/jetbrains/kotlin/kotlin-stdlib/2.1.21/kotlin-stdlib-2.1.21.jar"
mkdir -p "$OUT/jars" "$OUT/res/xml" "$OUT/res/raw" "$OUT/classes" "$OUT/dex"
case $(uname -s) in MINGW*|MSYS*) SEP=';' ;; *) SEP=: ;; esac
CP=
for j in $JARS; do
  f="$OUT/jars/$(basename "$j")"
  [ -f "$f" ] || curl -fsS -o "$f" "$M/$j"
  case $f in *.aar)
    unzip -p "$f" classes.jar > "${f%.aar}.jar"
    f=${f%.aar}.jar ;;
  esac
  CP="$CP $f"
done
cp res/xml/*.xml "$OUT/res/xml/"
cp "$CA" "$OUT/res/raw/ca.pem"
"$BT/aapt2" compile --dir "$OUT/res" -o "$OUT/res.zip"
set -- $CP
javac -nowarn --release 11 -cp "$JAR$SEP$1$SEP$2$SEP$3" -d "$OUT/classes" Client.java
java -cp "$BT/lib/d8.jar" com.android.tools.r8.D8 --min-api 26 --lib "$JAR" \
  --output "$OUT/dex" $CP "$OUT"/classes/lab/okhttp/*.class
[ -f "$OUT/debug.jks" ] || keytool -genkeypair -keystore "$OUT/debug.jks" -storepass android \
  -keypass android -alias lab -keyalg RSA -validity 10000 -dname CN=lab
# One package per process that runs at a time: starting a second run in one ends the first.
for i in 0 1 2 3 4 5; do
  "$BT/aapt2" link -I "$JAR" --manifest AndroidManifest.xml --min-sdk-version 26 --target-sdk-version 36 \
    --rename-manifest-package "lab.okhttp$i" --rename-instrumentation-target-package "lab.okhttp$i" \
    -o "$OUT/unsigned.apk" "$OUT/res.zip"
  (cd "$OUT/dex" && jar uf ../unsigned.apk ./*.dex)
  "$BT/zipalign" -f 4 "$OUT/unsigned.apk" "$OUT/client$i.apk"
  java -jar "$BT/lib/apksigner.jar" sign --ks "$OUT/debug.jks" --ks-pass pass:android "$OUT/client$i.apk"
done
