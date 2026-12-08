"""Firma las versiones publicadas de Consulta Catastral.

Busca el archivo más reciente de la app (app-vNNN.html) y de cada herramienta
(<id>-vNN.html). Si cambió respecto a version.json / herramientas.json, recalcula
tamaño y sha256, sube seq y firma con ECDSA P-256 (SHA-256, firma r||s en base64),
con el mismo mensaje que verifica el cargador:

  app:          consulta-catastral|seq|v|archivo|sha256|tam
  herramienta:  consulta-catastral-herramienta|id|seq|v|archivo|sha256|tam

La llave privada llega por la variable FIRMA_LLAVE (secret del repo). Antes de
firmar se comprueba que corresponde a una de las llaves públicas del cargador.
"""
import base64, datetime, glob, hashlib, json, os, re, sys

from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec, utils

PUBS = {
    'p': 'BFdnBWM0CJ+gWjf6bvVyLrS82FVm/nxsGmCDOpFN29dryFAzhDNNgkCpgxafspCakY2A0GJ6swL+nROS0MzbyXk=',
    'r': 'BPEa7sTTjPZ2vheOci3Kno6fVzBYXFBlHdEE1VEwnam2SV/qvsWiP+R4QVEiOl8RcpfkBcAw4WOS/ykEJbPXAGs=',
}


def falla(msg):
    print('::error::' + msg)
    sys.exit(1)


def carga_llave(txt):
    txt = (txt or '').strip()
    if not txt:
        falla('El secret FIRMA_LLAVE está vacío o no existe.')
    if txt.startswith('{'):                                   # JWK
        try:
            d = json.loads(txt)['d']
            d += '=' * (-len(d) % 4)
            return ec.derive_private_key(int.from_bytes(base64.urlsafe_b64decode(d), 'big'), ec.SECP256R1())
        except Exception as e:
            falla('La llave parece JWK pero no se pudo leer: %s' % e)
    if '-----BEGIN' in txt:                                   # PEM (PKCS8 o SEC1)
        try:
            return serialization.load_pem_private_key(txt.encode(), password=None)
        except Exception as e:
            falla('La llave PEM no se pudo leer: %s' % e)
    limpio = re.sub(r'\s+', '', txt)
    crudo = None
    if re.fullmatch(r'[0-9a-fA-F]{64}', limpio):
        crudo = bytes.fromhex(limpio)
    else:
        try:
            crudo = base64.b64decode(limpio + '=' * (-len(limpio) % 4), altchars=b'-_' if ('-' in limpio or '_' in limpio) else None)
        except Exception:
            falla('No reconozco el formato de la llave (PEM, JWK, base64 o hex).')
    if len(crudo) == 32:
        return ec.derive_private_key(int.from_bytes(crudo, 'big'), ec.SECP256R1())
    try:                                                      # DER en base64
        return serialization.load_der_private_key(crudo, password=None)
    except Exception:
        falla('No reconozco el formato de la llave (%d bytes).' % len(crudo))


def llave_de(priv):
    if not isinstance(priv, ec.EllipticCurvePrivateKey) or priv.curve.name != 'secp256r1':
        falla('La llave no es ECDSA P-256.')
    pub = base64.b64encode(priv.public_key().public_bytes(
        serialization.Encoding.X962, serialization.PublicFormat.UncompressedPoint)).decode()
    for k, v in PUBS.items():
        if v == pub:
            return k
    falla('La llave no corresponde a ninguna llave pública del cargador; no se firmó nada.')


def firma(priv, msg):
    der = priv.sign(msg.encode(), ec.ECDSA(hashes.SHA256()))
    r, s = utils.decode_dss_signature(der)
    return base64.b64encode(r.to_bytes(32, 'big') + s.to_bytes(32, 'big')).decode()


def ultimo(prefijo):
    mejor = None
    for f in glob.glob(prefijo + '-v*.html'):
        m = re.fullmatch(re.escape(prefijo) + r'-v(\d+)\.html', os.path.basename(f))
        if m and (mejor is None or int(m.group(1)) > mejor[0]):
            mejor = (int(m.group(1)), f)
    return mejor


def datos(archivo):
    b = open(archivo, 'rb').read()
    return len(b), hashlib.sha256(b).hexdigest()


def notas_de(hid, v):
    """Notas de la versión desde novedades.json (texto para el aviso «Novedades»; no entra en lo firmado)."""
    try:
        L = json.load(open('novedades.json', encoding='utf8')).get(hid) or []
    except (OSError, ValueError):
        return ''
    for e in L:
        if isinstance(e, dict) and e.get('v') == v:
            return '\n'.join(str(n).strip() for n in (e.get('notas') or []) if str(n).strip())
    return ''


def guarda(ruta, obj):
    with open(ruta, 'w', encoding='utf8') as f:
        json.dump(obj, f, ensure_ascii=False, indent=1)


def main():
    hoy = datetime.datetime.now(datetime.timezone(datetime.timedelta(hours=-6))).date().isoformat()
    priv = None
    cambios = []

    def llave():
        nonlocal priv
        if priv is None:
            priv = carga_llave(os.environ.get('FIRMA_LLAVE'))
            print('Llave reconocida: "%s"' % llave_de(priv))
        return priv

    # ── app ──
    v = json.load(open('version.json', encoding='utf8'))
    u = ultimo('app')
    if u:
        n, archivo = u
        tam, sha = datos(archivo)
        if archivo != v['archivo'] or sha != v['sha256'] or tam != v['tam']:
            if n < v['seq']:
                falla('%s es más viejo que la versión publicada (seq %d).' % (archivo, v['seq']))
            p = llave()
            v.update({'v': 'v%d' % n, 'seq': n, 'fecha': hoy, 'archivo': archivo, 'tam': tam, 'sha256': sha,
                      'notas': notas_de('consulta', 'v%d' % n) or os.environ.get('NOTAS', '') or '', 'llave': llave_de(p)})
            v['firma'] = firma(p, '|'.join(map(str, ['consulta-catastral', v['seq'], v['v'], v['archivo'], v['sha256'], v['tam']])))
            guarda('version.json', v)
            cambios.append('app %s' % v['v'])

    # ── herramientas ──
    h = json.load(open('herramientas.json', encoding='utf8'))
    for hid, o in h['herr'].items():
        u = ultimo(hid)
        if not u:
            continue
        n, archivo = u
        tam, sha = datos(archivo)
        if archivo == o['archivo'] and sha == o['sha256'] and tam == o['tam']:
            continue
        p = llave()
        o.update({'v': 'v%d' % n, 'seq': o['seq'] + 1, 'fecha': hoy, 'archivo': archivo, 'tam': tam, 'sha256': sha,
                  'notas': notas_de(hid, 'v%d' % n), 'llave': llave_de(p)})
        o['firma'] = firma(p, '|'.join(map(str, ['consulta-catastral-herramienta', hid, o['seq'], o['v'], o['archivo'], o['sha256'], o['tam']])))
        cambios.append('%s %s' % (hid, o['v']))
    if any(c.split()[0] != 'app' for c in cambios):
        guarda('herramientas.json', h)

    if os.environ.get('SOLO_PROBAR_LLAVE'):
        llave()

    print('Firmado: ' + (', '.join(cambios) if cambios else 'nada nuevo'))
    with open(os.environ.get('GITHUB_OUTPUT', os.devnull), 'a') as f:
        f.write('cambios=%s\n' % ', '.join(cambios))


if __name__ == '__main__':
    main()
