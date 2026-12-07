"""Reject ambiguous Dockerfile bases, including ARG overrides and multistage bases."""
import argparse
from pathlib import Path
import re


def check(text):
    args, stages, bases = {}, set(), []
    logical = re.sub(r'\\\r?\n', ' ', text)
    for raw in logical.splitlines():
        line = raw.strip()
        if not line or line.startswith('#'):
            continue
        keyword, _, value = line.partition(' ')
        if keyword.upper() == 'ARG' and not bases:
            name, sep, default = value.partition('=')
            args[name.strip()] = default.strip() if sep else None
        if keyword.upper() != 'FROM':
            continue
        tokens = value.split()
        while tokens and tokens[0].startswith('--'):
            tokens.pop(0)
        if not tokens or len(tokens) not in (1, 3) or (len(tokens) == 3 and tokens[1].upper() != 'AS'):
            raise ValueError('FROM invalido.')
        base = tokens[0]
        if '$' in base:
            # Build args can override even a safe default. Do not permit that bypass.
            raise ValueError('Las bases FROM deben ser literales; ARG puede alterar el digest.')
        if base.lower() not in stages:
            if not re.fullmatch(r'[^\s@]+:[A-Za-z0-9_][A-Za-z0-9_.-]*@sha256:[a-f0-9]{64}', base):
                raise ValueError('Toda imagen base requiere tag explicito y digest SHA256.')
            tag = base.split('@')[0].rsplit(':', 1)[1]
            if tag.lower() == 'latest':
                raise ValueError('La base latest no esta permitida.')
            bases.append(base)
        if len(tokens) == 3:
            if tokens[2].lower() in stages:
                raise ValueError('Nombre de etapa duplicado.')
            stages.add(tokens[2].lower())
    if not bases:
        raise ValueError('Dockerfile sin imagen base verificable.')
    return bases


if __name__ == '__main__':
    parser = argparse.ArgumentParser()
    parser.add_argument('file', nargs='?', default='Dockerfile')
    try:
        check(Path(parser.parse_args().file).read_text(encoding='utf-8'))
    except (OSError, ValueError) as error:
        raise SystemExit(str(error)) from None
    print('Bases de todas las etapas: tag explicito y digest inmutable.')
