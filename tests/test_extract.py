import os
import time

import pytest

import rules
from rules import extract_indicators, refang, validate_input

MD5 = "44d88612fea8a8f36de82e1278abb02f"
SHA1 = "3395856ce81f2b7382dee72602f798b642f14140"
SHA256 = "275a021bbfb6489e54d471899f7db9d1663fc695ec2fe2a2c4538aabf651fd0f"


def values(text, kind):
    return [i["value"] for i in extract_indicators(text) if i["type"] == kind]


# ---------------------------------------------------------------- Validación


def test_empty_input_is_rejected():
    with pytest.raises(ValueError, match="vacía"):
        validate_input("   \n", 100)


def test_input_too_large_is_rejected():
    with pytest.raises(ValueError, match="máximo"):
        validate_input("a" * 101, 100)


def test_size_is_measured_in_utf8_bytes():
    validate_input("ñ" * 50, 100)          # 100 bytes: justo en el límite
    with pytest.raises(ValueError):
        validate_input("ñ" * 51, 100)      # 102 bytes


# ---------------------------------------------------------------- Defang


def test_refang():
    assert refang("hxxps://evil[.]com/a") == "https://evil.com/a"
    assert refang("user[@]corp(dot)com") == "user@corp.com"
    assert refang("10[.]0[.]0[.]1") == "10.0.0.1"


# ---------------------------------------------------------------- IPs


def test_public_and_private_ipv4():
    found = [i for i in extract_indicators("src=10.0.0.5 dst=8.8.8.8") if i["type"] == "ip"]
    assert found == [
        {"type": "ip", "value": "10.0.0.5", "is_public": False, "ambiguous": False},
        {"type": "ip", "value": "8.8.8.8", "is_public": True, "ambiguous": False},
    ]


def test_invalid_ipv4_and_version_numbers_are_ignored():
    assert values("ip 999.1.1.1 y versión 1.2.3.4.5", "ip") == []


def test_ipv6_is_normalized():
    assert values("conexión a 2001:4860:4860:0000:0000:0000:0000:8888", "ip") == ["2001:4860:4860::8888"]


def test_times_and_mac_addresses_are_not_ipv6():
    assert values("a las 10:30:45 desde 00:1a:2b:3c:4d:5e", "ip") == []


# ---------------------------------------------------------------- Dominios, URLs y correos


def test_defanged_url_and_its_domain():
    text = "El usuario abrió hxxps://login-microsoft[.]example[.]com/auth?x=1."
    assert values(text, "url") == ["https://login-microsoft.example.com/auth?x=1"]
    assert values(text, "domain") == ["login-microsoft.example.com"]


def test_email_and_its_domain():
    text = "Remitente: John.Doe@Corp-Mail.com"
    assert values(text, "email") == ["john.doe@corp-mail.com"]
    assert values(text, "domain") == ["corp-mail.com"]     # "john.doe" no se toma como dominio


def test_email_simple():
    text = "Remitente: Soporte@Corp-Mail.com"
    assert values(text, "email") == ["soporte@corp-mail.com"]
    assert values(text, "domain") == ["corp-mail.com"]


def test_page_in_url_path_is_not_a_domain():
    assert values("https://portal.example.org/login.php?id=2", "domain") == ["portal.example.org"]


def test_file_names_are_files_not_domains():
    text = "Se ejecutó invoice.pdf.exe desde factura.docx y cmd.exe"
    assert values(text, "domain") == []
    assert values(text, "file") == ["invoice.pdf.exe", "factura.docx", "cmd.exe"]


# ---------------------------------------------------------------- Extensiones que también son TLD (.zip, .mov, .py, .sh)


def item(text, value):
    return next(i for i in extract_indicators(text) if i["value"] == value)


def test_ambiguous_name_in_url_is_a_domain():
    text = "El usuario visitó hxxps://evil[.]zip/descarga"
    assert values(text, "domain") == ["evil.zip"]
    assert values(text, "file") == []


def test_ambiguous_name_in_email_is_a_domain():
    assert values("Remitente: alerts@billing.zip", "domain") == ["billing.zip"]


@pytest.mark.parametrize("text", [
    "dns query: evil.zip",
    "domain=evil.zip",
    "Host evil.zip",
    'sni="evil.zip"',
])
def test_ambiguous_name_with_network_context_is_a_domain(text):
    assert item(text, "evil.zip") == {"type": "domain", "value": "evil.zip", "is_public": None, "ambiguous": False}


@pytest.mark.parametrize("text", [
    r"Archivo creado: C:\Users\Public\evil.zip",
    "Se descargó /tmp/payload.sh",
])
def test_ambiguous_name_in_a_path_is_a_file(text):
    name = text.replace("\\", "/").rsplit("/", 1)[1]
    found = item(text, name)
    assert found["type"] == "file" and found["ambiguous"] is False


@pytest.mark.parametrize("text", ["evil.zip", "El adjunto se llamaba evil.zip"])
def test_ambiguous_name_without_context_is_both_domain_and_file(text):
    assert extract_indicators(text) == [
        {"type": "domain", "value": "evil.zip", "is_public": None, "ambiguous": True},
        {"type": "file", "value": "evil.zip", "is_public": None, "ambiguous": True},
    ]


def test_real_tld_that_is_not_a_file_extension_is_a_domain():
    assert values("Conexión a evil.top y a corp.cl", "domain") == ["evil.top", "corp.cl"]


# ---------------------------------------------------------------- Hashes


def test_hashes_by_length():
    text = f"md5={MD5.upper()} sha1={SHA1} sha256={SHA256}"
    assert values(text, "md5") == [MD5]
    assert values(text, "sha1") == [SHA1]
    assert values(text, "sha256") == [SHA256]


def test_part_of_a_longer_hash_is_not_a_shorter_hash():
    assert values(SHA256, "md5") == []
    assert values(SHA256, "sha1") == []


def test_xml_namespace_is_not_an_indicator():
    text = ("<Event xmlns='http://schemas.microsoft.com/win/2004/08/events/event'>"
            "<Data>descarga desde https://evil.example.org/x</Data></Event>")
    assert values(text, "url") == ["https://evil.example.org/x"]
    assert "schemas.microsoft.com" not in values(text, "domain")


def test_falcon_identifiers_are_not_hashes():
    # Casos reales: IDs de Falcon de 32 caracteres hexadecimales junto a un hash de verdad.
    text = (f"CompositeId: 0c6ae0d1d2c148c39f80e55975e37e27:ind:5367aed9d561467aa028063d5b7aff1a:15106-10294 "
            f"AgentId 5367aed9d561467aa028063d5b7aff1a agent_id=11112222333344445555666677778888 md5={MD5}")
    assert values(text, "md5") == [MD5]


def test_json_and_arn_identifiers_are_not_hashes():
    # Casos reales: evento de Falcon en JSON y hallazgo de GuardDuty.
    text = ('{"aid":"6467b49dbd8e4c67bfa5ee01403e024c","cid":"0c6ae0d1d2c148c39f80e55975e37e27",'
            '"arn":"arn:aws:guardduty:us-east-1:1:detector/b2c5261d48f1123f7ca7d79fe7110819/finding/'
            '74d132d8d6cd58b3aaecf3eb82fcc048", "id": "74d132d8d6cd58b3aaecf3eb82fcc048",'
            f'"SHA256HashData":"{SHA256}", "md5": "{MD5}"}}')
    assert values(text, "md5") == [MD5]
    assert values(text, "sha256") == [SHA256]


def test_hashes_inside_sysmon_xml_are_kept():
    text = f"<Data Name='Hashes'>SHA1={SHA1.upper()},MD5={MD5.upper()},SHA256={SHA256.upper()}</Data>"
    assert (values(text, "sha1"), values(text, "md5"), values(text, "sha256")) == ([SHA1], [MD5], [SHA256])


def test_hash_after_a_word_ending_in_id_is_kept():
    assert values(f"Android sample {MD5}", "md5") == [MD5]
    assert values(f"paid {MD5}", "md5") == [MD5]


def test_javascript_code_is_not_domains():
    # Caso real: mshta con JScript en línea.
    text = ("mshta.exe \"javascript:var f=new ActiveXObject('Scripting.FileSystemObject');"
            "var r=JSON.parse(t);for(i=0;i<r.length;i++){a.push(n);}f.GetStandardStream(1).Write(JSON.stringify(c));\"")
    assert values(text, "domain") == []
    assert values(text, "file") == ["mshta.exe"]


def test_real_domains_still_found():
    assert values("Conexión a portal.example.com y evil.top, correo a x@corp.cl", "domain") == \
        ["corp.cl", "portal.example.com", "evil.top"]


@pytest.mark.parametrize("text", ['"FixedFileVersion":"2.7.0.0"', "Chrome/158.0.0.0 Safari/537.36", "version 10.0.0.1"])
def test_version_numbers_are_not_ips(text):
    assert values(text, "ip") == []


def test_ips_in_urls_and_text_are_kept():
    assert values("conexión a 8.8.8.8 y http://1.2.3.4/x", "ip") == ["8.8.8.8", "1.2.3.4"]


def test_file_name_with_underscores_does_not_leave_fragments():
    text = r"\Downloads\Intel_TBT3_FW_UPDATE_NVM46_J69V2_A08_4.46.155.003.exe escribió DBUtilDrv2.sys"
    assert "46.155.003.exe" not in values(text, "file")
    assert values(text, "file") == ["dbutildrv2.sys"]


# ---------------------------------------------------------------- Actualización diaria de los TLD (sin red)


@pytest.fixture
def tld_copy(tmp_path, monkeypatch):
    """Copia temporal de la lista de TLD, para no tocar config/iana_tlds.txt."""
    copy = tmp_path / "iana_tlds.txt"
    copy.write_text(rules.TLD_FILE.read_text(encoding="utf-8"), encoding="utf-8")
    monkeypatch.setattr(rules, "TLD_FILE", copy)
    monkeypatch.setattr(rules, "IANA_TLDS", set(rules.IANA_TLDS))
    return copy


def make_old(path):
    old = time.time() - 2 * 86400
    os.utime(path, (old, old))


def iana_text(extra=()):
    return "# Version 2099010100, Last Updated test\n" + "\n".join(
        sorted({t.upper() for t in rules.IANA_TLDS} | set(extra))) + "\n"


def test_recent_list_is_not_downloaded(tld_copy):
    def fail():
        raise AssertionError("no debía descargar")
    assert rules.refresh_tlds(fetch=fail) == "vigente"


def test_old_list_is_replaced_with_a_valid_download(tld_copy):
    make_old(tld_copy)
    result = rules.refresh_tlds(fetch=lambda: iana_text(extra=["NUEVOTLD"]))
    assert result.startswith("actualizada")
    assert "nuevotld" in rules.IANA_TLDS and "NUEVOTLD" in tld_copy.read_text(encoding="utf-8")
    assert values("visita evil.nuevotld", "domain") == ["evil.nuevotld"]


@pytest.mark.parametrize("download", ["<html>error del proxy</html>", "# Version 1\nCOM\nNET\n"])
def test_invalid_download_keeps_the_previous_list(tld_copy, download):
    make_old(tld_copy)
    before = tld_copy.read_text(encoding="utf-8")
    assert rules.refresh_tlds(fetch=lambda: download).startswith("sin cambios")
    assert tld_copy.read_text(encoding="utf-8") == before


def test_failed_download_keeps_the_previous_list(tld_copy):
    make_old(tld_copy)

    def offline():
        raise OSError("sin red")
    assert rules.refresh_tlds(fetch=offline) == "sin cambios: no se pudo descargar (OSError)"
    assert "com" in rules.IANA_TLDS


def test_duplicates_are_removed():
    assert values(f"{MD5} otra vez {MD5}", "md5") == [MD5]


def test_text_without_indicators():
    assert extract_indicators("El usuario reporta que su equipo está lento.") == []
