"""Compatibilidad con el comando anterior; la implementacion vive en zap/issues.py."""
try:
    from .zap.issues import main, publish
except ImportError:
    from zap.issues import main, publish


if __name__ == "__main__":
    raise SystemExit(main())
