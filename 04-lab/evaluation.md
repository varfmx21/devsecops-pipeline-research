A. SAST — SQL Injection
Ya podemos realizar esta prueba porque tenemos el PR #2.

Descarga las referencias y crea dos directorios de trabajo independientes, sin modificar tu repositorio actual:
git fetch origin

git worktree add --detach ../lab-sast-before \
  19c3d63535c56e3444b775f74a7aa352f12861fa

git worktree add --detach ../lab-sast-after \
  56d8d4e152fba6516c5e75367160738dfbd88b6f

  Construye ambas imágenes:
docker build -t research-sast:before \
  ../lab-sast-before/target-app

docker build -t research-sast:after \
  ../lab-sast-after/target-app

  Ejecuta los contenedores únicamente en tu entorno local, sin acceso a credenciales reales ni volúmenes sensibles:
docker run -d --rm --name sast-before \
  -p 127.0.0.1:5001:5000 research-sast:before

docker run -d --rm --name sast-after \
  -p 127.0.0.1:5002:5000 research-sast:after

RESULTS:

semgrep scan \
  --config p/default \
  --config p/owasp-top-ten \
  --severity ERROR \
  --sarif-output=../sast-before.sarif \
  target-app/

BEFORE:
"
❯ semgrep scan \
  --config p/default \
  --config p/owasp-top-ten \
  --severity ERROR \
  --sarif-output=../sast-after.sarif \
  target-app/

┌──── ○○○ ────┐
│ Semgrep CLI │
└─────────────┘

⠙ Loading rules from registry...                                                                        Scanning 12 files (only git-tracked) with 334 Code rules:
            
  CODE RULES
                                                                                                        
  Language      Rules   Files          Origin      Rules                                                
 ─────────────────────────────        ───────────────────                                               
  <multilang>      45      12          Community     334                                                
  python           96       4                                                                           
  js               32       1                                                                           
  terraform        16       1                                                                           
  dockerfile        4       1                                                                           
                                                                                                        
                    
  SUPPLY CHAIN RULES
                                                                       
  💎 Sign in with `semgrep login` and run               
     `semgrep ci` to find dependency vulnerabilities and
     advanced cross-file findings.                                     
                                                                       
          
  PROGRESS
   
  ━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━ 100% 0:00:00                                                                                                        
                    
                    
┌──────────────────┐
│ 11 Code Findings │
└──────────────────┘
                                        
    target-app/Dockerfile
   ❯❯❱ dockerfile.security.last-user-is-root.last-user-is-root
          ❰❰ Blocking ❱❱
          The last user in the container is 'root'. This is a security hazard because if an 
          attacker gains control of the container they will have root access. Switch back to
          another user after running commands as 'root'.                                    
          Details: https://sg.run/5Z43                                                      
                                                                                            
            5┆ USER root
                                    
    target-app/app.py
   ❯❯❱ python.flask.security.audit.hardcoded-config.avoid_hardcoded_config_SECRET_KEY
          ❰❰ Blocking ❱❱
          Hardcoded variable `SECRET_KEY` detected. Use environment variables or config files
          instead                                                                            
          Details: https://sg.run/Ekde                                                       
                                                                                             
           17┆ app.config['SECRET_KEY'] = 'super-secret-key-12345'
   
   ❯❯❱ python.django.security.injection.tainted-sql-string.tainted-sql-string
          ❰❰ Blocking ❱❱
          Detected user input used to manually construct a SQL string. This is usually bad  
          practice because manual construction could accidentally result in a SQL injection.
          An attacker could use a SQL injection to steal or modify contents of the database.
          Instead, use a parameterized query which is available by default in most database 
          engines. Alternatively, consider using the Django object-relational mappers (ORM) 
          instead of raw SQL queries.                                                       
          Details: https://sg.run/PbZp                                                      
                                                                                            
           51┆ query = f"SELECT * FROM users WHERE username = '{username}'"
   
   ❯❯❱ python.flask.security.injection.tainted-sql-string.tainted-sql-string
          ❰❰ Blocking ❱❱
          Detected user input used to manually construct a SQL string. This is usually bad  
          practice because manual construction could accidentally result in a SQL injection.
          An attacker could use a SQL injection to steal or modify contents of the database.
          Instead, use a parameterized query which is available by default in most database 
          engines. Alternatively, consider using an object-relational mapper (ORM) such as  
          SQLAlchemy which will protect your queries.                                       
          Details: https://sg.run/JxZj                                                      
                                                                                            
           51┆ query = f"SELECT * FROM users WHERE username = '{username}'"
   
   ❯❯❱ python.sqlalchemy.security.sqlalchemy-execute-raw-query.sqlalchemy-execute-raw-query
          ❰❰ Blocking ❱❱
          Avoiding SQL string concatenation: untrusted input concatenated with raw SQL query
          can result in SQL Injection. In order to execute raw query safely, prepared       
          statement should be used. SQLAlchemy provides TextualSQL to easily used prepared  
          statement with named parameters. For complex SQL composition, use SQL Expression  
          Language or Schema Definition Language. In most cases, SQLAlchemy ORM will be a   
          better option.                                                                    
          Details: https://sg.run/2b1L                                                      
                                                                                            
           52┆ cursor.execute(query)
   
   ❯❯❱ python.lang.security.dangerous-system-call.dangerous-system-call
          ❰❰ Blocking ❱❱
          Found user-controlled data used in a system call. This could allow a malicious actor
          to execute commands. Use the 'subprocess' module instead, which is easier to use    
          without accidentally exposing a command injection vulnerability.                    
          Details: https://sg.run/k0W7                                                        
                                                                                              
           60┆ output = os.popen(f'ls -la {filename}').read()
   
   ❯❯❱ python.flask.security.dangerous-template-string.dangerous-template-string
          ❰❰ Blocking ❱❱
          Found a template created with string formatting. This is susceptible to server-side
          template injection and cross-site scripting attacks.                               
          Details: https://sg.run/b79E                                                       
                                                                                             
           67┆ template = f'<h1>Hello, {name}!</h1><p>Welcome to our site.</p>'
           68┆ return render_template_string(template)
   
   ❯❯❱ python.flask.security.insecure-deserialization.insecure-deserialization
          ❰❰ Blocking ❱❱
          Detected the use of an insecure deserialization library in a Flask route. These   
          libraries are prone to code execution vulnerabilities. Ensure user data does not  
          enter this function. To fix this, try to avoid serializing whole objects. Consider
          instead using a serializer such as JSON.                                          
          Details: https://sg.run/N45z                                                      
                                                                                            
           89┆ obj = pickle.loads(bytes.fromhex(data))
                                               
    target-app/terraform/main.tf
   ❯❯❱ terraform.lang.security.ec2-imdsv1-optional.ec2-imdsv1-optional
          ❰❰ Blocking ❱❱
          AWS EC2 Instance allowing use of the IMDSv1
          Details: https://sg.run/J3BQ               
                                                     
           58┆ resource "aws_instance" "web" {
           59┆   ami           = "ami-0c55b159cbfafe1f0"
           60┆   instance_type = "t2.micro"
           61┆ 
           62┆   # SSH open to world
           63┆   vpc_security_group_ids = [aws_security_group.allow_all.id]
           64┆ 
           65┆   # VULNERABILITY: Root volume not encrypted
           66┆   root_block_device {
           67┆     volume_size = 8
             [hid 10 additional lines, adjust with --max-lines-per-finding] 
                                      
    target-app/utils.py
   ❯❯❱ python.lang.security.deserialization.avoid-pyyaml-load.avoid-pyyaml-load
          ❰❰ Blocking ❱❱
          Detected a possible YAML deserialization vulnerability. `yaml.unsafe_load`,        
          `yaml.Loader`, `yaml.CLoader`, and `yaml.UnsafeLoader` are all known to be unsafe  
          methods of deserializing YAML. An attacker with control over the YAML input could  
          create special YAML input that allows the attacker to run arbitrary Python code.   
          This would allow the attacker to steal files, download and install malware, or     
          otherwise take over the machine. Use `yaml.safe_load` or `yaml.SafeLoader` instead.
          Details: https://sg.run/we9Y                                                       
                                                                                             
           ▶▶┆ Autofix ▶ yaml.load(data['yaml_data'], Loader=yaml.Loader)
           24┆ parsed = yaml.load(data['yaml_data'], Loader=yaml.Loader)
   
   ❯❯❱ python.lang.security.audit.subprocess-shell-true.subprocess-shell-true
          ❰❰ Blocking ❱❱
          Found 'subprocess' function 'run' with 'shell=True'. This is dangerous because this 
          call will spawn the command using a shell process. Doing so propagates current shell
          settings and variables, which makes it much easier for a malicious actor to execute 
          commands. Use 'shell=False' instead.                                                
          Details: https://sg.run/J92w                                                        
                                                                                              
           ▶▶┆ Autofix ▶ False
           39┆ subprocess.run(cmd, shell=True)

                
                
┌──────────────┐
│ Scan Summary │
└──────────────┘
✅ Scan completed successfully.
 • Findings: 11 (11 blocking)
 • Rules run: 193
 • Targets scanned: 12
 • Parsed lines: ~100.0%
 • Scan was limited to files tracked by git
 • For a detailed list of skipped files and lines, run semgrep with the --verbose flag
Ran 193 rules on 12 files: 11 findings.
💎 Missed out on 3687 pro rules since you aren't logged in!
⚡ Supercharge Semgrep OSS when you create a free account at https://sg.run/rules.

~/Desktop/lab-sast-before @19c3d635                                      devsecops-in-depth 01:13:06 AM
❯ 

![sast beofre scan](image-1.png)
"

AFTER:
"
❯ semgrep scan \
  --config p/default \
  --config p/owasp-top-ten \
  --severity ERROR \
  --sarif-output=../sast-after.sarif \
  target-app/

┌──── ○○○ ────┐
│ Semgrep CLI │
└─────────────┘

⠹ Loading rules from registry...                                                                        Scanning 12 files (only git-tracked) with 334 Code rules:
            
  CODE RULES
                                                                                                        
  Language      Rules   Files          Origin      Rules                                                
 ─────────────────────────────        ───────────────────                                               
  <multilang>      45      12          Community     334                                                
  python           96       4                                                                           
  js               32       1                                                                           
  terraform        16       1                                                                           
  dockerfile        4       1                                                                           
                                                                                                        
                    
  SUPPLY CHAIN RULES
                                                                       
  💎 Sign in with `semgrep login` and run               
     `semgrep ci` to find dependency vulnerabilities and
     advanced cross-file findings.                                     
                                                                       
          
  PROGRESS
   
  ━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━ 100% 0:00:00                                                                                                        
                   
                   
┌─────────────────┐
│ 8 Code Findings │
└─────────────────┘
                                        
    target-app/Dockerfile
   ❯❯❱ dockerfile.security.last-user-is-root.last-user-is-root
          ❰❰ Blocking ❱❱
          The last user in the container is 'root'. This is a security hazard because if an 
          attacker gains control of the container they will have root access. Switch back to
          another user after running commands as 'root'.                                    
          Details: https://sg.run/5Z43                                                      
                                                                                            
            5┆ USER root
                                    
    target-app/app.py
   ❯❯❱ python.flask.security.audit.hardcoded-config.avoid_hardcoded_config_SECRET_KEY
          ❰❰ Blocking ❱❱
          Hardcoded variable `SECRET_KEY` detected. Use environment variables or config files
          instead                                                                            
          Details: https://sg.run/Ekde                                                       
                                                                                             
           17┆ app.config['SECRET_KEY'] = 'super-secret-key-12345'
   
   ❯❯❱ python.lang.security.dangerous-system-call.dangerous-system-call
          ❰❰ Blocking ❱❱
          Found user-controlled data used in a system call. This could allow a malicious actor
          to execute commands. Use the 'subprocess' module instead, which is easier to use    
          without accidentally exposing a command injection vulnerability.                    
          Details: https://sg.run/k0W7                                                        
                                                                                              
           60┆ output = os.popen(f'ls -la {filename}').read()
   
   ❯❯❱ python.flask.security.dangerous-template-string.dangerous-template-string
          ❰❰ Blocking ❱❱
          Found a template created with string formatting. This is susceptible to server-side
          template injection and cross-site scripting attacks.                               
          Details: https://sg.run/b79E                                                       
                                                                                             
           67┆ template = f'<h1>Hello, {name}!</h1><p>Welcome to our site.</p>'
           68┆ return render_template_string(template)
   
   ❯❯❱ python.flask.security.insecure-deserialization.insecure-deserialization
          ❰❰ Blocking ❱❱
          Detected the use of an insecure deserialization library in a Flask route. These   
          libraries are prone to code execution vulnerabilities. Ensure user data does not  
          enter this function. To fix this, try to avoid serializing whole objects. Consider
          instead using a serializer such as JSON.                                          
          Details: https://sg.run/N45z                                                      
                                                                                            
           89┆ obj = pickle.loads(bytes.fromhex(data))
                                               
    target-app/terraform/main.tf
   ❯❯❱ terraform.lang.security.ec2-imdsv1-optional.ec2-imdsv1-optional
          ❰❰ Blocking ❱❱
          AWS EC2 Instance allowing use of the IMDSv1
          Details: https://sg.run/J3BQ               
                                                     
           58┆ resource "aws_instance" "web" {
           59┆   ami           = "ami-0c55b159cbfafe1f0"
           60┆   instance_type = "t2.micro"
           61┆ 
           62┆   # SSH open to world
           63┆   vpc_security_group_ids = [aws_security_group.allow_all.id]
           64┆ 
           65┆   # VULNERABILITY: Root volume not encrypted
           66┆   root_block_device {
           67┆     volume_size = 8
             [hid 10 additional lines, adjust with --max-lines-per-finding] 
                                      
    target-app/utils.py
   ❯❯❱ python.lang.security.deserialization.avoid-pyyaml-load.avoid-pyyaml-load
          ❰❰ Blocking ❱❱
          Detected a possible YAML deserialization vulnerability. `yaml.unsafe_load`,        
          `yaml.Loader`, `yaml.CLoader`, and `yaml.UnsafeLoader` are all known to be unsafe  
          methods of deserializing YAML. An attacker with control over the YAML input could  
          create special YAML input that allows the attacker to run arbitrary Python code.   
          This would allow the attacker to steal files, download and install malware, or     
          otherwise take over the machine. Use `yaml.safe_load` or `yaml.SafeLoader` instead.
          Details: https://sg.run/we9Y                                                       
                                                                                             
           ▶▶┆ Autofix ▶ yaml.load(data['yaml_data'], Loader=yaml.Loader)
           24┆ parsed = yaml.load(data['yaml_data'], Loader=yaml.Loader)
   
   ❯❯❱ python.lang.security.audit.subprocess-shell-true.subprocess-shell-true
          ❰❰ Blocking ❱❱
          Found 'subprocess' function 'run' with 'shell=True'. This is dangerous because this 
          call will spawn the command using a shell process. Doing so propagates current shell
          settings and variables, which makes it much easier for a malicious actor to execute 
          commands. Use 'shell=False' instead.                                                
          Details: https://sg.run/J92w                                                        
                                                                                              
           ▶▶┆ Autofix ▶ False
           39┆ subprocess.run(cmd, shell=True)

                
                
┌──────────────┐
│ Scan Summary │
└──────────────┘
✅ Scan completed successfully.
 • Findings: 8 (8 blocking)
 • Rules run: 193
 • Targets scanned: 12
 • Parsed lines: ~100.0%
 • Scan was limited to files tracked by git
 • For a detailed list of skipped files and lines, run semgrep with the --verbose flag
Ran 193 rules on 12 files: 8 findings.
💎 Missed out on 3687 pro rules since you aren't logged in!
⚡ Supercharge Semgrep OSS when you create a free account at https://sg.run/rules.

~/Desktop/lab-sast-after @56d8d4e1                                                          01:13:18 AM
❯ 

![sast-after-scan](image.png)
"


SCA:

git fetch origin

git worktree add --detach ../lab-sca-before \
  19c3d63535c56e3444b775f74a7aa352f12861fa

git worktree add --detach ../lab-sca-after \
  639e52286d575a2fca721bd40b71a265aa2368bb

  Paso 2. Construir ambas imágenes
docker build -t research-sca:before \
  ../lab-sca-before/target-app

docker build -t research-sca:after \
  ../lab-sca-after/target-app


  docker run -d --rm --name sca-before \
  -p 127.0.0.1:5003:5000 research-sca:before

docker run -d --rm --name sca-after \
  -p 127.0.0.1:5004:5000 research-sca:after

  RESULTS:

  "docker ps
CONTAINER ID   IMAGE                          COMMAND                  CREATED          STATUS          PORTS                                                 NAMES
ed208f60400e   research-sca:after             "python app.py"          28 minutes ago   Up 28 minutes   127.0.0.1:5004->5000/tcp                              sca-after
de26d15be7d0   research-sca:before            "python app.py"          28 minutes ago   Up 28 minutes   127.0.0.1:5003->5000/tcp                              sca-before
fa5f3c58da7d   research-sast:after            "python app.py"          46 minutes ago   Up 46 minutes   127.0.0.1:5002->5000/tcp                              sast-after
66adfe07193d   research-sast:before           "python app.py"          47 minutes ago   Up 46 minutes   127.0.0.1:5001->5000/tcp                              sast-before
789d1584ff0a   portfolio-varfmx21-portfolio   "/docker-entrypoint.…"   5 months ago     Up 47 minutes   80/tcp, 0.0.0.0:4321->8080/tcp, [::]:4321->8080/tcp   varfmx_portfolio"

❯ docker exec sca-before python -c \
  "from importlib.metadata import version; print(version('flask'))"
2.3.3
❯ docker exec sca-after python -c \
  "from importlib.metadata import version; print(version('flask'))"
3.1.3

❯ docker exec sca-before python -m pip check

docker exec sca-after python -m pip check
No broken requirements found.
No broken requirements found.


❯ for port in 5003 5004; do
  for path in "/" "/xss?name=Visitor" "/hash?data=test"; do
    echo "Port: $port - Endpoint: $path"
    /usr/bin/curl -sS -o /dev/null -w "HTTP %{http_code}\n" "http://127.0.0.1:$port$path"
  done
done

Port: 5003 - Endpoint: /
HTTP 200
Port: 5003 - Endpoint: /xss?name=Visitor
HTTP 200
Port: 5003 - Endpoint: /hash?data=test
HTTP 200
Port: 5004 - Endpoint: /
HTTP 200
Port: 5004 - Endpoint: /xss?name=Visitor
HTTP 200
Port: 5004 - Endpoint: /hash?data=test
HTTP 200

❯ syft version
grype version
grype db update
grype db status
Application:   syft
Version:       1.57.2
BuildDate:     [not provided]
GitCommit:     [not provided]
GitDescription: [not provided]
Platform:      linux/amd64
GoVersion:     go1.27.4-X:nodwarf5
Compiler:      gc
SchemaVersion: 16.1.13
Application:         grype
Version:             0.122.1
BuildDate:           2026-11-18T14:07:06Z
GitCommit:           8f3ddeddc4a4ed6314248aaf0a7c510f98db8882
GitDescription:      v0.122.1
Platform:            linux/amd64
GoVersion:           go1.27.3
Compiler:            gc
Syft Version:        v1.57.2
Supported DB Schema: 6
 ✔ Vulnerability DB                [updated]  
Vulnerability database updated to latest version!
Path:      /home/varfmx21/.cache/grype/db/6/vulnerability.db
Schema:    v6.1.10
Built:     2026-12-06T06:20:04Z
From:      https://grype.anchore.io/databases/v6/vulnerability-db_v6.1.10_2026-12-06T00:22:39Z_1796538004.tar.zst?checksum=sha256%3A0a1374c49ff7d19ba620501b73b6316fcac293a89651ed2dd2bd01dcf15c7e3c
Status:    valid




❯ syft version
❯ syft docker:research-sca:before \
  -o cyclonedx-json=../sca-before-sbom.json

syft docker:research-sca:after \
  -o cyclonedx-json=../sca-after-sbom.json
 ✔ Loaded image                                                                                                                           research-sca:before
 ✔ Parsed image                                                                       sha256:3fb7f814b1b5b596a987745c668d8cf67d1d81352b1786baa9291b784804ef41
 ✔ Cataloged contents                                                                        d1ed1d298a7536a33aeb9dbc880dae50bfaf1ad71977acb537b321b3d1a51bcd
   ├── ✔ Packages                        [133 packages]  
   ├── ✔ Executables                     [781 executables]  
   ├── ✔ File metadata                   [2,737 locations]  
   └── ✔ File digests                    [2,737 files]  
 ✔ Loaded image                                                                                                                            research-sca:after
 ✔ Parsed image                                                                       sha256:2c85b869bd8c3c959c65e0aa7687d1295ef7baa9481939aaeb00f70caf43b4cd
 ✔ Cataloged contents                                                                        b93975c754c13a87a567d7cc167d0b34791b96c5486ad0b58af1a904d22e3918
   ├── ✔ Packages                        [133 packages]  
   ├── ✔ Executables                     [781 executables]  
   ├── ✔ File metadata                   [2,737 locations]  
   └── ✔ File digests                    [2,737 files]  

   ❯ GRYPE_DB_AUTO_UPDATE=false grype \
  sbom:../sca-before-sbom.json \
  --only-fixed -o json > ../sca-before.json
 ✔ Scanned for vulnerabilities     [431 vulnerability matches]  
   ├── by severity: 24 critical, 249 high, 223 medium, 47 low, 64 negligible (3 unknown)
   └── by status:   431 fixed, 179 not-fixed, 179 ignored 

❯ GRYPE_DB_AUTO_UPDATE=false grype \
  sbom:../sca-after-sbom.json \
  --only-fixed -o json > ../sca-after.json
 ✔ Scanned for vulnerabilities     [430 vulnerability matches]  
   ├── by severity: 24 critical, 249 high, 223 medium, 46 low, 64 negligible (3 unknown)
   └── by status:   430 fixed, 179 not-fixed, 179 ignored 


❯ syft version
❯ echo "BEFORE:"
jq '.matches | length' ../sca-before.json

echo "AFTER:"
jq '.matches | length' ../sca-after.json
BEFORE:
431
AFTER:
430

~/Desktop/devsecops-pipeline-research main*                                                                                                        02:01:44 AM
❯ 

❯ jq '[.matches[] | select(
  (.artifact.name | ascii_downcase) == "flask" and
  (.vulnerability.id == "GHSA-68rp-wp8r-4726" or
   .vulnerability.id == "CVE-2026-27205")
)]' ../sca-before.json
[
  {
    "vulnerability": {
      "id": "GHSA-68rp-wp8r-4726",
      "dataSource": "https://github.com/advisories/GHSA-68rp-wp8r-4726",
      "namespace": "github:language:python",
      "severity": "Low",
      "urls": [
        "https://github.com/pallets/flask/security/advisories/GHSA-68rp-wp8r-4726",
        "https://github.com/pallets/flask/commit/089cb86dd22bff589a4eafb7ab8e42dc357623b4",
        "https://github.com/pallets/flask/releases/tag/3.1.3",
        "https://nvd.nist.gov/vuln/detail/CVE-2026-27205"
      ],
      "description": "Flask session does not add `Vary: Cookie` header when accessed in some ways",
      "cvss": [
        {
          "type": "Secondary",
          "version": "4.0",
          "vector": "CVSS:4.0/AV:N/AC:L/AT:P/PR:N/UI:P/VC:L/VI:N/VA:N/SC:N/SI:N/SA:N",
          "metrics": {
            "baseScore": 2.3
          },
          "vendorMetadata": {}
        }
      ],
      "epss": [
        {
          "cve": "CVE-2026-27205",
          "epss": 0.00405,
          "percentile": 0.36869,
          "date": "2026-12-05"
        }
      ],
      "cwes": [
        {
          "cve": "CVE-2026-27205",
          "cwe": "CWE-524",
          "source": "security-advisories@github.com",
          "type": "Secondary"
        }
      ],
      "fix": {
        "versions": [
          "3.1.3"
        ],
        "state": "fixed",
        "available": [
          {
            "version": "3.1.3",
            "date": "2026-03-04",
            "kind": "first-observed"
          }
        ]
      },
      "advisories": [],
      "risk": 0.107325
    },
    "relatedVulnerabilities": [
      {
        "id": "CVE-2026-27205",
        "dataSource": "https://nvd.nist.gov/vuln/detail/CVE-2026-27205",
        "namespace": "nvd:cpe",
        "severity": "Medium",
        "urls": [
          "https://github.com/pallets/flask/commit/089cb86dd22bff589a4eafb7ab8e42dc357623b4",
          "https://github.com/pallets/flask/releases/tag/3.1.3",
          "https://github.com/pallets/flask/security/advisories/GHSA-68rp-wp8r-4726"
        ],
        "description": "Flask is a web server gateway interface (WSGI) web application framework. In versions 3.1.2 and below, when the session object is accessed, Flask should set the Vary: Cookie header., resulting in a Use of Cache Containing Sensitive Information vulnerability. The logic instructs caches not to cache the response, as it may contain information specific to a logged in user. This is handled in most cases, but some forms of access such as the Python in operator were overlooked. The severity and risk depend on the application being hosted behind a caching proxy that doesn't ignore responses with cookies, not setting a Cache-Control header to mark pages as private or non-cacheable, and accessing the session in a way that only touches keys without reading values or mutating the session. The issue has been fixed in version 3.1.3.",
        "cvss": [
          {
            "source": "nvd@nist.gov",
            "type": "Primary",
            "version": "3.1",
            "vector": "CVSS:3.1/AV:N/AC:L/PR:N/UI:R/S:U/C:L/I:N/A:N",
            "metrics": {
              "baseScore": 4.3,
              "exploitabilityScore": 2.9,
              "impactScore": 1.5
            },
            "vendorMetadata": {}
          },
          {
            "source": "security-advisories@github.com",
            "type": "Secondary",
            "version": "4.0",
            "vector": "CVSS:4.0/AV:N/AC:L/AT:P/PR:N/UI:P/VC:L/VI:N/VA:N/SC:N/SI:N/SA:N/E:X/CR:X/IR:X/AR:X/MAV:X/MAC:X/MAT:X/MPR:X/MUI:X/MVC:X/MVI:X/MVA:X/MSC:X/MSI:X/MSA:X/S:X/AU:X/R:X/V:X/RE:X/U:X",
            "metrics": {
              "baseScore": 2.3
            },
            "vendorMetadata": {}
          }
        ],
        "epss": [
          {
            "cve": "CVE-2026-27205",
            "epss": 0.00405,
            "percentile": 0.36869,
            "date": "2026-12-05"
          }
        ],
        "cwes": [
          {
            "cve": "CVE-2026-27205",
            "cwe": "CWE-524",
            "source": "security-advisories@github.com",
            "type": "Secondary"
          }
        ]
      }
    ],
    "matchDetails": [
      {
        "type": "exact-direct-match",
        "matcher": "python-matcher",
        "searchedBy": {
          "language": "python",
          "namespace": "github:language:python",
          "package": {
            "name": "flask",
            "version": "2.3.3"
          }
        },
        "found": {
          "vulnerabilityID": "GHSA-68rp-wp8r-4726",
          "versionConstraint": "<3.1.3 (python)"
        },
        "fix": {
          "suggestedVersion": "3.1.3"
        }
      }
    ],
    "artifact": {
      "id": "pkg:pypi/flask@2.3.3?package-id=21ca381ef090cb7e",
      "name": "flask",
      "version": "2.3.3",
      "type": "python",
      "locations": [
        {
          "path": "/usr/local/lib/python3.9/site-packages/flask-2.3.3.dist-info/METADATA",
          "layerID": "sha256:936988f88ea63847737da78293fcbffcf1f5776fee267350e81bb3e64250655d",
          "accessPath": ""
        },
        {
          "path": "/usr/local/lib/python3.9/site-packages/flask-2.3.3.dist-info/RECORD",
          "layerID": "sha256:936988f88ea63847737da78293fcbffcf1f5776fee267350e81bb3e64250655d",
          "accessPath": ""
        }
      ],
      "language": "python",
      "licenses": [
        "BSD-3-Clause"
      ],
      "cpes": [
        "cpe:2.3:a:python-flask:python-flask:2.3.3:*:*:*:*:*:*:*",
        "cpe:2.3:a:python-flask:python_flask:2.3.3:*:*:*:*:*:*:*",
        "cpe:2.3:a:python_flask:python-flask:2.3.3:*:*:*:*:*:*:*",
        "cpe:2.3:a:python_flask:python_flask:2.3.3:*:*:*:*:*:*:*",
        "cpe:2.3:a:python:python-flask:2.3.3:*:*:*:*:*:*:*",
        "cpe:2.3:a:python:python_flask:2.3.3:*:*:*:*:*:*:*",
        "cpe:2.3:a:flask:python-flask:2.3.3:*:*:*:*:*:*:*",
        "cpe:2.3:a:flask:python_flask:2.3.3:*:*:*:*:*:*:*",
        "cpe:2.3:a:python-flask:flask:2.3.3:*:*:*:*:*:*:*",
        "cpe:2.3:a:python_flask:flask:2.3.3:*:*:*:*:*:*:*",
        "cpe:2.3:a:python:flask:2.3.3:*:*:*:*:*:*:*",
        "cpe:2.3:a:flask:flask:2.3.3:*:*:*:*:*:*:*"
      ],
      "purl": "pkg:pypi/flask@2.3.3",
      "upstreams": []
    }
  }
]
❯ jq '[.matches[] | select(
  (.artifact.name | ascii_downcase) == "flask" and
  (.vulnerability.id == "GHSA-68rp-wp8r-4726" or
   .vulnerability.id == "CVE-2026-27205")
)]' ../sca-after.json
[]

~/Desktop/devsecops-pipeline-research main*                                                                                                        02:02:26 AM
❯ 

❯ jq -n \
  --slurpfile before ../sca-before.json \
  --slurpfile after ../sca-after.json \
  'def keys($r): [$r.matches[] |
    {package: .artifact.name,
     type: .artifact.type,
     vulnerability: .vulnerability.id}] | unique;
  keys($after[0]) - keys($before[0])'
[]

~/Desktop/devsecops-pipeline-research main*                                                                                                        02:02:50 AM
❯ 

![github actions sca overview](image-2.png)
![github actions sca code change](image-3.png)

![github actions sast overview](image-4.png)
![github actions sca code change](image-5.png)