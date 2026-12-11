import pytest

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


def test_duplicates_are_removed():
    assert values(f"{MD5} otra vez {MD5}", "md5") == [MD5]


def test_text_without_indicators():
    assert extract_indicators("El usuario reporta que su equipo está lento.") == []
