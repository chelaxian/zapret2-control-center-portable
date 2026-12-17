#!/usr/bin/env python3
"""Apply imported configuration with the Linux adapter's rollback checks."""
import json
import engine
import linux_engine

linux_engine.install()
ok, message = linux_engine.start(engine.load_store())
print(json.dumps({'ok': ok, 'message': message}, ensure_ascii=False))
if not ok:
    raise SystemExit(1)
