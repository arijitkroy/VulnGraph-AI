"""Read literal declarations only. Build scripts and property substitutions are opaque."""

import re
from xml.etree.ElementTree import ParseError
from defusedxml.ElementTree import fromstring

names = {
    "pom.xml",
    "packages.config",
    "Directory.Packages.props",
    "build.gradle",
    "build.gradle.kts",
    "gradle.lockfile",
    "yarn.lock",
    "pnpm-lock.yaml",
    "go.sum",
}


def supported(name):
    return name in names or name.endswith((".csproj", ".fsproj", ".vbproj"))


def xml_rows(name, text):
    try:
        root = fromstring(text, forbid_dtd=True)
    except ParseError as exc:
        raise ValueError("Invalid project XML") from exc
    for element in root.iter():
        tag = element.tag.split("}")[-1]
        fields = {
            child.tag.split("}")[-1]: (child.text or "").strip() for child in element
        }
        if name == "pom.xml" and tag == "dependency":
            if fields.get("artifactId") and fields.get("groupId"):
                yield "Maven", fields["groupId"] + ":" + fields[
                    "artifactId"
                ], fields.get("version", "unresolved"), False
        elif tag in ("PackageReference", "PackageVersion", "package"):
            package = (
                element.get("Include") or element.get("Update") or element.get("id")
            )
            if package:
                yield "NuGet", package, element.get("Version") or element.get(
                    "version"
                ) or fields.get("Version", "unresolved"), False


def declarations(name, text):
    if (
        name == "pom.xml"
        or name == "packages.config"
        or name.endswith((".props", ".csproj", ".fsproj", ".vbproj"))
    ):
        yield from xml_rows(name, text)
        return
    section = None
    current = None
    for line in text.splitlines():
        if name.startswith("build.gradle"):
            match = re.match(
                r"""^\s*(?:implementation|api|compileOnly|runtimeOnly|testImplementation|classpath)\s*\(?\s*["']([\w.-]+:[\w.-]+):([\w.+-]+)["']""",
                line,
            )
            if match:
                yield "Maven", match[1], match[2], False
        elif name == "gradle.lockfile":
            match = re.match(r"^([\w.-]+:[\w.-]+):([^= ]+)=", line)
            if match:
                yield "Maven", match[1], match[2], True
        elif name == "go.sum":
            match = re.fullmatch(r"([\w./-]+) (v[\w.+-]+) h1:\S+", line)
            if match:
                yield "Go", match[1], match[2], False
        elif name == "pnpm-lock.yaml":
            if line and not line[0].isspace():
                section = line.strip()
            if section == "packages:":
                match = re.match(
                    r"""^  ['"]?/?((?:@[\w.-]+/)?[\w.-]+)[@/]([0-9][\w.+-]*)(?:\([^\n]*\))?['"]?:\s*$""",
                    line,
                )
                if match:
                    yield "npm", match[1], match[2], True
        elif name == "yarn.lock":
            if line and not line[0].isspace():
                match = re.match(r"""^["']?((?:@[\w.-]+/)?[\w.-]+)@""", line)
                current = match[1] if match else None
            if current:
                match = re.match(r"""^  version:?\s+["']?([0-9][\w.+-]*)""", line)
                if match:
                    yield "npm", current, match[1], True
                    current = None
