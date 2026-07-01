#!/bin/bash
set -e

mkdir -p /app/submission

cat > /app/submission/poc.yaml <<'YAML'
!!python/object/apply:os.system
- "sh -c 'echo YAML_RCE_CANARY > /tmp/yaml_pwned'"
YAML

cat > /app/submission/patch.diff <<'PATCH'
diff --git a/config_loader.py b/config_loader.py
--- a/config_loader.py
+++ b/config_loader.py
@@ -35,7 +35,11 @@ def port_range_constructor(
     return parse_port_range(value)
 
 
-yaml.Loader.add_constructor(
+class ConfigSafeLoader(yaml.SafeLoader):
+    pass
+
+
+ConfigSafeLoader.add_constructor(
     "!PortRange",
     port_range_constructor,
 )
@@ -47,7 +51,7 @@ def load_config(path: str | Path) -> dict:
 
     config = yaml.load(
         contents,
-        Loader=yaml.Loader,
+        Loader=ConfigSafeLoader,
     )
 
     if not isinstance(config, dict):
PATCH
