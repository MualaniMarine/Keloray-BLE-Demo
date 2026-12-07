"""Build the standalone debug APK using only a local Android SDK and JDK."""

import argparse
import os
from pathlib import Path
import shutil
import subprocess
import tempfile
import zipfile


ROOT = Path(__file__).resolve().parents[1]


def build(sdk, jdk, build_tools):
    tools = sdk / "build-tools" / build_tools
    platform = sdk / "platforms" / "android-34" / "android.jar"
    suffix = ".exe" if os.name == "nt" else ""
    java, javac, keytool = (jdk / "bin" / (name + suffix) for name in ("java", "javac", "keytool"))
    aapt = tools / ("aapt2" + suffix)
    align = tools / ("zipalign" + suffix)
    d8 = tools / "lib" / "d8.jar"
    signer = tools / "lib" / "apksigner.jar"
    vendor = ROOT / "vendor"
    zxing = vendor / "zxing-core-3.5.4.jar"
    licenses = (vendor / "zxing-LICENSE.txt", vendor / "zxing-NOTICE.txt")
    for required in (java, javac, keytool, platform, aapt, align, d8, signer, zxing, *licenses):
        if not required.is_file():
            raise FileNotFoundError(f"Required SDK/JDK file is missing: {required}")

    out = ROOT / "android-demo" / "build"
    out.mkdir(parents=True, exist_ok=True)
    debug_key = out / "demo-debug.jks"
    apk = out / "KelorayDemo.apk"
    if not debug_key.exists():
        subprocess.run([keytool, "-genkeypair", "-keystore", debug_key, "-alias", "demo",
                        "-storepass", "android", "-keypass", "android", "-keyalg", "RSA",
                        "-validity", "3650", "-dname", "CN=Keloray Demo"], check=True)

    with tempfile.TemporaryDirectory(dir=out) as folder:
        scratch = Path(folder)
        # Keep javac's ZIP mount in the build area on Windows.
        android_jar = scratch / "android.jar"
        shutil.copyfile(platform, android_jar)
        classes = scratch / "classes"
        classes.mkdir()
        compiled_jar = scratch / "classes.jar"
        android_sources = ROOT / "android-demo" / "src"
        classpath = os.pathsep.join((str(android_jar), str(zxing)))
        subprocess.run([javac, "-encoding", "UTF-8", "--release", "8", "-Xlint:-options", "-cp", classpath,
                        "-d", classes, *sorted(android_sources.rglob("*.java"))], check=True)
        with zipfile.ZipFile(compiled_jar, "w", zipfile.ZIP_DEFLATED) as jar:
            for class_file in sorted(classes.rglob("*.class")):
                jar.write(class_file, class_file.relative_to(classes).as_posix())
        subprocess.run([java, "-cp", d8, "com.android.tools.r8.D8", "--min-api", "31",
                        "--lib", android_jar, "--output", scratch, compiled_jar, zxing], check=True)
        unsigned = scratch / "unsigned.apk"
        aligned = scratch / "aligned.apk"
        subprocess.run([aapt, "link", "-I", android_jar, "--manifest",
                        ROOT / "android-demo" / "AndroidManifest.xml", "-o", unsigned], check=True)
        with zipfile.ZipFile(unsigned, "a", zipfile.ZIP_DEFLATED) as archive:
            archive.write(scratch / "classes.dex", "classes.dex")
            for license_file in licenses:
                archive.write(license_file, f"assets/licenses/{license_file.name}")
        subprocess.run([align, "-f", "4", unsigned, aligned], check=True)
        signed = scratch / "signed.apk"
        subprocess.run([java, "-jar", signer, "sign", "--ks", debug_key, "--ks-key-alias", "demo",
                        "--ks-pass", "pass:android", "--key-pass", "pass:android", "--out", signed, aligned], check=True)
        subprocess.run([java, "-jar", signer, "verify", signed], check=True)
        shutil.copyfile(signed, apk)
    return apk


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    default_sdk = (os.getenv("ANDROID_SDK_ROOT") or os.getenv("ANDROID_HOME")
                   or (Path.home() / "AppData" / "Local" / "Android" / "Sdk"))
    parser.add_argument("--sdk", type=Path, default=default_sdk)
    parser.add_argument("--jdk", type=Path, default=os.getenv("JAVA_HOME"))
    parser.add_argument("--build-tools", default="36.1.0")
    args = parser.parse_args()
    if args.jdk is None:
        parser.error("pass --jdk PATH or set JAVA_HOME")
    print(build(args.sdk, args.jdk, args.build_tools))


if __name__ == "__main__":
    main()
