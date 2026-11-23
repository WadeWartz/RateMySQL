"""Static security rule catalog for RateMySQL (No AI required)."""

import re
from typing import List
from ratemysql.models import Category, Rule, Severity

CONFIG_FILES = [
    "*.cnf", "*.ini", "*.conf", "*.env*", "*docker-compose*.yml",
    "*docker-compose*.yaml", "*.yaml", "*.yml", "*.json", "*.toml", "*.properties",
    "*.py", "*.js", "*.ts", "*.php", "*.rb", "*.go", "*.java", "*.cs"
]

MY_CNF_FILES = ["*.cnf", "*.ini", "*.conf", "*docker-compose*.yml", "*docker-compose*.yaml"]
ENV_AND_CONFIG_FILES = [
    "*.env*", "*docker-compose*.yml", "*docker-compose*.yaml",
    "*.yaml", "*.yml", "*.json", "*.toml", "*.ini", "*.cnf", "*.conf", "*.properties",
    "*config*.py", "*settings*.py", "*config*.js", "*config*.ts", "*config*.php",
    "*database*.php", "*db*.py", "*db*.js", "*db*.ts"
]
SQL_FILES = ["*.sql"]
CODE_FILES = ["*.py", "*.js", "*.ts", "*.jsx", "*.tsx", "*.php", "*.java", "*.go", "*.rb", "*.cs"]


def get_all_rules() -> List[Rule]:
    """Return the complete catalog of static SQL security rules."""
    rules: List[Rule] = [
        # =====================================================================
        # 1. CẤU HÌNH DATABASE & KẾT NỐI (Category.CONFIG)
        # =====================================================================
        Rule(
            id="SQL-CFG-001",
            title="Database mở kết nối ra toàn bộ địa chỉ mạng (bind-address = 0.0.0.0)",
            category=Category.CONFIG,
            severity=Severity.HIGH,
            penalty=15,
            cwe="CWE-284",
            description=(
                "Cấu hình `bind-address = 0.0.0.0` hoặc `::` cho phép MySQL/MariaDB hoặc PostgreSQL "
                "lắng nghe kết nối từ mọi giao diện mạng, làm tăng nguy cơ bị tấn công brute-force hoặc khai thác từ xa."
            ),
            recommendation=(
                "Đổi `bind-address = 127.0.0.1` (hoặc IP mạng nội bộ/VLAN riêng của ứng dụng) trong `my.cnf` / `postgresql.conf`."
            ),
            file_patterns=MY_CNF_FILES + ["*.conf"],
            regex_patterns=[
                re.compile(r"^\s*bind[-_]address\s*=\s*(0\.0\.0\.0|::|\*)\b", re.IGNORECASE),
                re.compile(r"^\s*listen_addresses\s*=\s*['\"]?\*['\"]?", re.IGNORECASE),
            ],
        ),
        Rule(
            id="SQL-CFG-002",
            title="Bật tính năng local_infile cho phép đọc file tùy ý trên máy chủ/client",
            category=Category.CONFIG,
            severity=Severity.HIGH,
            penalty=14,
            cwe="CWE-73",
            description=(
                "Bật `local_infile = 1` (hoặc `local-infile=ON` / `allowLoadLocalInfile=true`) cho phép thực thi "
                "`LOAD DATA LOCAL INFILE`, có thể bị lợi dụng để đọc các file nhạy cảm trên hệ thống nếu bị SQL Injection."
            ),
            recommendation=(
                "Đặt `local_infile = 0` trong `my.cnf` và tắt cờ `local_infile` / `allowLoadLocalInfile` trên chuỗi kết nối client."
            ),
            file_patterns=CONFIG_FILES,
            regex_patterns=[
                re.compile(r"^\s*local[-_]infile\s*(=\s*(1|ON|true)\b|$)", re.IGNORECASE),
                re.compile(r"(local_infile\s*=\s*True|allowLoadLocalInfile\s*=\s*true)", re.IGNORECASE),
            ],
        ),
        Rule(
            id="SQL-CFG-003",
            title="Vô hiệu hóa hoàn toàn kiểm tra quyền truy cập (skip-grant-tables)",
            category=Category.CONFIG,
            severity=Severity.CRITICAL,
            penalty=25,
            cwe="CWE-306",
            description=(
                "Tùy chọn `skip-grant-tables` cho phép bất kỳ ai kết nối vào MySQL mà không cần mật khẩu và có toàn quyền (root)."
            ),
            recommendation=(
                "Xóa ngay lập tức dòng `skip-grant-tables` khỏi `my.cnf`, `my.ini` hoặc tham số khởi chạy Docker."
            ),
            file_patterns=MY_CNF_FILES,
            regex_patterns=[
                re.compile(r"^\s*[-]*skip[-_]grant[-_]tables\b", re.IGNORECASE),
            ],
        ),
        Rule(
            id="SQL-CFG-004",
            title="Không giới hạn thư mục xuất/nhập file (secure_file_priv rỗng)",
            category=Category.CONFIG,
            severity=Severity.CRITICAL,
            penalty=20,
            cwe="CWE-552",
            description=(
                "Cấu hình `secure_file_priv = \"\"` cho phép câu lệnh `SELECT ... INTO OUTFILE` hoặc `LOAD_FILE()` đọc/ghi file "
                "ở bất kỳ đâu trên server mà tiến trình DB có quyền, dễ dẫn đến chiếm quyền điều khiển (Webshell / RCE)."
            ),
            recommendation=(
                "Đặt `secure_file_priv = NULL` để cấm hoàn toàn việc xuất/nhập file, hoặc chỉ định một thư mục cố định, biệt lập."
            ),
            file_patterns=MY_CNF_FILES,
            regex_patterns=[
                re.compile(r"^\s*secure[-_]file[-_]priv\s*=\s*(['\"]\s*['\"]|$)", re.IGNORECASE),
            ],
        ),
        Rule(
            id="SQL-CFG-005",
            title="Tắt mã hóa SSL/TLS trên kết nối tới cơ sở dữ liệu",
            category=Category.CONFIG,
            severity=Severity.MEDIUM,
            penalty=8,
            cwe="CWE-319",
            description=(
                "Kết nối cơ sở dữ liệu tắt SSL/TLS (`sslmode=disable`, `useSSL=false`, `ssl-mode=DISABLED`, `rejectUnauthorized: false`) "
                "khiến dữ liệu và mật khẩu truyền qua mạng dưới dạng bản rõ (cleartext), dễ bị nghe lén (MITM)."
            ),
            recommendation=(
                "Sử dụng `sslmode=verify-full` hoặc `ssl-mode=REQUIRED` và bật xác thực chứng chỉ (`rejectUnauthorized: true`)."
            ),
            file_patterns=CONFIG_FILES,
            regex_patterns=[
                re.compile(
                    r"(sslmode\s*=\s*disable|ssl[-_]mode\s*=\s*DISABLED|useSSL\s*=\s*false|ssl\s*:\s*false|rejectUnauthorized\s*:\s*false)",
                    re.IGNORECASE,
                ),
            ],
        ),
        Rule(
            id="SQL-CFG-006",
            title="Cho phép thực thi nhiều câu lệnh SQL cùng lúc (multiStatements / allowMultiQueries)",
            category=Category.CONFIG,
            severity=Severity.HIGH,
            penalty=15,
            cwe="CWE-89",
            description=(
                "Bật `multiStatements: true` hoặc `allowMultiQueries=true` cho phép chèn dấu chấm phẩy `;` để chạy hàng loạt câu lệnh "
                "(Stacked Queries) như `; DROP TABLE users; --` khi có lỗ hổng SQL Injection."
            ),
            recommendation=(
                "Tắt `multiStatements: false` / `allowMultiQueries=false` trong cấu hình driver kết nối cơ sở dữ liệu."
            ),
            file_patterns=CONFIG_FILES,
            regex_patterns=[
                re.compile(r"(multiStatements\s*:\s*true|allowMultiQueries\s*=\s*true|CLIENT\.MULTI_STATEMENTS)", re.IGNORECASE),
            ],
        ),
        Rule(
            id="SQL-CFG-007",
            title="Cổng cơ sở dữ liệu (3306/5432/1433) phơi bày trực tiếp ra toàn mạng trong Docker",
            category=Category.CONFIG,
            severity=Severity.MEDIUM,
            penalty=8,
            cwe="CWE-668",
            description=(
                "Map cổng DB trực tiếp trong Docker (`\"3306:3306\"` hoặc `\"5432:5432\"`) mà không giới hạn `127.0.0.1` "
                "sẽ mở cổng DB ra ngoài Internet thông qua iptables của Docker (vượt qua cả UFW mặc định)."
            ),
            recommendation=(
                "Chỉ bind vào localhost: `\"127.0.0.1:3306:3306\"` hoặc chỉ dùng mạng nội bộ Docker (`expose`) không map `ports` ra host."
            ),
            file_patterns=["*docker-compose*.yml", "*docker-compose*.yaml"],
            regex_patterns=[
                re.compile(r"^\s*-\s*['\"]?(0\.0\.0\.0:)?(3306|5432|1433):(3306|5432|1433)['\"]?\s*$"),
            ],
        ),
        Rule(
            id="SQL-CFG-008",
            title="Cấu hình SQL Mode rỗng hoặc thiếu STRICT_TRANS_TABLES",
            category=Category.CONFIG,
            severity=Severity.MEDIUM,
            penalty=6,
            cwe="CWE-20",
            description=(
                "Đặt `sql_mode = \"\"` hoặc tắt chế độ Strict khiến MySQL tự động cắt ngắn dữ liệu quá dài (SQL Truncation Attack) "
                "hoặc tự ép kiểu dữ liệu sai thay vì báo lỗi."
            ),
            recommendation=(
                "Thiết lập `sql_mode = \"STRICT_TRANS_TABLES,NO_ENGINE_SUBSTITUTION,NO_ZERO_DATE,NO_ZERO_IN_DATE,ERROR_FOR_DIVISION_BY_ZERO\"`."
            ),
            file_patterns=MY_CNF_FILES + SQL_FILES,
            regex_patterns=[
                re.compile(r"sql[-_]mode\s*=\s*['\"]\s*['\"]", re.IGNORECASE),
            ],
        ),
        Rule(
            id="SQL-CFG-009",
            title="Bật tùy chọn skip-symbolic-links=0 (Cho phép Symbolic Links trong DB)",
            category=Category.CONFIG,
            severity=Severity.MEDIUM,
            penalty=6,
            cwe="CWE-59",
            description=(
                "Cho phép Symbolic Links (`symbolic-links=1`) có thể bị lợi dụng để ghi đè các file hệ thống bên ngoài thư mục datadir của MySQL."
            ),
            recommendation=(
                "Đặt `symbolic-links = 0` hoặc `skip-symbolic-links` trong file cấu hình `my.cnf`."
            ),
            file_patterns=MY_CNF_FILES,
            regex_patterns=[
                re.compile(r"^\s*symbolic[-_]links\s*=\s*(1|ON|true)\b", re.IGNORECASE),
            ],
        ),

        # =====================================================================
        # 2. XÁC THỰC & MẬT KHẨU (Category.AUTH)
        # =====================================================================
        Rule(
            id="SQL-AUTH-001",
            title="Sử dụng tài khoản quản trị tối cao (root / sa / postgres) cho ứng dụng",
            category=Category.AUTH,
            severity=Severity.HIGH,
            penalty=14,
            cwe="CWE-250",
            description=(
                "Kết nối ứng dụng trực tiếp bằng tài khoản `root`, `sa`, hoặc `postgres` vi phạm nguyên tắc đặc quyền tối thiểu (Least Privilege). "
                "Nếu ứng dụng bị SQL Injection, kẻ tấn công sẽ có toàn quyền trên toàn bộ các database trong server."
            ),
            recommendation=(
                "Tạo một tài khoản DB riêng cho ứng dụng (ví dụ: `app_user`) và chỉ cấp quyền `SELECT, INSERT, UPDATE, DELETE` trên database cần thiết."
            ),
            file_patterns=ENV_AND_CONFIG_FILES,
            regex_patterns=[
                re.compile(r"^\s*(DB_USER|DB_USERNAME|MYSQL_USER|POSTGRES_USER|DATABASE_USER| username|\"user\"|'user')\s*[:=]\s*['\"]?(root|sa|postgres)['\"]?\s*[,;]?\s*$", re.IGNORECASE),
                re.compile(r"(mysql|postgresql|postgres|mssql|mariadb)(\+\w+)?://(root|sa|postgres):", re.IGNORECASE),
            ],
        ),
        Rule(
            id="SQL-AUTH-002",
            title="Mật khẩu cơ sở dữ liệu bị bỏ trống hoặc bật cờ ALLOW_EMPTY_PASSWORD",
            category=Category.AUTH,
            severity=Severity.CRITICAL,
            penalty=22,
            cwe="CWE-258",
            description=(
                "Cơ sở dữ liệu được cấu hình không có mật khẩu (`DB_PASSWORD=\"\"`, `MYSQL_ALLOW_EMPTY_PASSWORD=yes`, `POSTGRES_HOST_AUTH_METHOD=trust`)."
            ),
            recommendation=(
                "Bắt buộc đặt mật khẩu mạnh cho tất cả tài khoản DB và tắt ngay `MYSQL_ALLOW_EMPTY_PASSWORD` / `trust` authentication."
            ),
            file_patterns=ENV_AND_CONFIG_FILES,
            regex_patterns=[
                re.compile(r"^\s*(DB_PASS|DB_PASSWORD|MYSQL_PASSWORD|MYSQL_ROOT_PASSWORD|POSTGRES_PASSWORD)\s*=\s*(['\"]\s*['\"]|)\s*$", re.IGNORECASE),
                re.compile(r"(MYSQL_ALLOW_EMPTY_PASSWORD\s*[:=]\s*['\"]?(yes|1|true)|POSTGRES_HOST_AUTH_METHOD\s*[:=]\s*['\"]?trust)", re.IGNORECASE),
                re.compile(r"['\"]?password['\"]?\s*[:=]\s*['\"]['\"]", re.IGNORECASE),
            ],
        ),
        Rule(
            id="SQL-AUTH-003",
            title="Sử dụng mật khẩu cơ sở dữ liệu yếu hoặc mặc định (Weak/Default Password)",
            category=Category.AUTH,
            severity=Severity.CRITICAL,
            penalty=20,
            cwe="CWE-521",
            description=(
                "Phát hiện mật khẩu DB cực kỳ phổ biến, dễ đoán (`root`, `admin`, `123456`, `password`, `postgres`, `secret`, `12345678`, `qwerty`)."
            ),
            recommendation=(
                "Thay thế bằng mật khẩu ngẫu nhiên có độ dài tối thiểu 16 ký tự và quản lý thông qua biến môi trường hoặc Secret Manager."
            ),
            file_patterns=ENV_AND_CONFIG_FILES + SQL_FILES,
            regex_patterns=[
                re.compile(
                    r"(DB_PASS|DB_PASSWORD|MYSQL_PASSWORD|MYSQL_ROOT_PASSWORD|POSTGRES_PASSWORD|['\"]?password['\"]?)\s*[:=]\s*['\"]?(root|admin|123456|12345678|password|postgres|secret|qwerty|1234|test|changeme|mysql)['\"]?\s*[,;]?\s*$",
                    re.IGNORECASE,
                ),
                re.compile(
                    r"(mysql|postgresql|postgres|mssql|mariadb)(\+\w+)?://[^:]+:(root|admin|123456|12345678|password|postgres|secret|qwerty|1234|test|changeme)@",
                    re.IGNORECASE,
                ),
                re.compile(
                    r"IDENTIFIED\s+BY\s+['\"](root|admin|123456|12345678|password|postgres|secret|qwerty|1234|test|changeme)['\"]",
                    re.IGNORECASE,
                ),
            ],
        ),
        Rule(
            id="SQL-AUTH-004",
            title="Hardcode chuỗi kết nối Database kèm mật khẩu trực tiếp trong mã nguồn",
            category=Category.AUTH,
            severity=Severity.HIGH,
            penalty=15,
            cwe="CWE-798",
            description=(
                "Chuỗi kết nối (Connection URI) chứa cả username và password được viết cứng (hardcode) trong file mã nguồn."
            ),
            recommendation=(
                "Đưa chuỗi kết nối vào biến môi trường (`os.environ.get('DATABASE_URL')` / `process.env.DATABASE_URL`) và không commit vào Git."
            ),
            file_patterns=CODE_FILES,
            regex_patterns=[
                re.compile(r"['\"](mysql|postgresql|postgres|mssql|mariadb)(\+\w+)?://[a-zA-Z0-9_.-]+:[^@\s'\"${}]+@[a-zA-Z0-9_.-]+", re.IGNORECASE),
            ],
        ),
        Rule(
            id="SQL-AUTH-005",
            title="Sử dụng giao thức xác thực cũ yếu (mysql_native_password / old_passwords)",
            category=Category.AUTH,
            severity=Severity.MEDIUM,
            penalty=6,
            cwe="CWE-327",
            description=(
                "Giao thức `mysql_native_password` hoặc `old_passwords=1` sử dụng thuật toán băm SHA-1 cũ, kém an toàn hơn `caching_sha2_password`."
            ),
            recommendation=(
                "Nâng cấp lên `caching_sha2_password` (mặc định từ MySQL 8.0+) và tắt `old_passwords`."
            ),
            file_patterns=MY_CNF_FILES + SQL_FILES,
            regex_patterns=[
                re.compile(r"(default[-_]authentication[-_]plugin\s*=\s*mysql_native_password|IDENTIFIED\s+WITH\s+mysql_native_password|old[-_]passwords\s*=\s*1)", re.IGNORECASE),
            ],
        ),

        # =====================================================================
        # 3. PHÂN QUYỀN & SCHEMA SQL (Category.SCHEMA)
        # =====================================================================
        Rule(
            id="SQL-SCH-001",
            title="Cấp toàn quyền (GRANT ALL PRIVILEGES) trên phạm vi toàn cục (*.*) hoặc từ mọi IP ('%')",
            category=Category.SCHEMA,
            severity=Severity.CRITICAL,
            penalty=20,
            cwe="CWE-250",
            description=(
                "Câu lệnh `GRANT ALL PRIVILEGES ON *.*` hoặc cấp quyền cho `'user'@'%'` cho phép tài khoản truy cập từ bất kỳ IP nào với quyền tối đa."
            ),
            recommendation=(
                "Chỉ cấp quyền tối thiểu cần thiết (`GRANT SELECT, INSERT, UPDATE ON app_db.*`) và giới hạn host cụ thể (ví dụ `'app_user'@'10.0.1.%'`)."
            ),
            file_patterns=SQL_FILES,
            regex_patterns=[
                re.compile(r"GRANT\s+ALL(\s+PRIVILEGES)?\s+ON\s+\*\.\*", re.IGNORECASE),
                re.compile(r"GRANT\s+ALL(\s+PRIVILEGES)?\s+ON\s+[^;]+TO\s+['\"]?[a-zA-Z0-9_-]+['\"]?@['\"]%['\"]", re.IGNORECASE),
            ],
        ),
        Rule(
            id="SQL-SCH-002",
            title="Tạo tài khoản Database cho phép kết nối từ mọi địa chỉ IP ('user'@'%') hoặc WITH GRANT OPTION",
            category=Category.SCHEMA,
            severity=Severity.HIGH,
            penalty=12,
            cwe="CWE-284",
            description=(
                "Tạo user với host `'%'` (`CREATE USER 'x'@'%'`) hoặc trao quyền `WITH GRANT OPTION` cho phép user đó cấp quyền cho user khác."
            ),
            recommendation=(
                "Giới hạn địa chỉ IP hoặc subnet được phép kết nối của user và bỏ `WITH GRANT OPTION` đối với tài khoản ứng dụng."
            ),
            file_patterns=SQL_FILES,
            regex_patterns=[
                re.compile(r"CREATE\s+USER\s+(IF\s+NOT\s+EXISTS\s+)?['\"]?[a-zA-Z0-9_-]+['\"]?@['\"]%['\"]", re.IGNORECASE),
                re.compile(r"\bWITH\s+GRANT\s+OPTION\b", re.IGNORECASE),
            ],
        ),
        Rule(
            id="SQL-SCH-003",
            title="Cấp quyền nguy hiểm trong SQL (FILE, SUPER, PROCESS, SHUTDOWN)",
            category=Category.SCHEMA,
            severity=Severity.HIGH,
            penalty=15,
            cwe="CWE-250",
            description=(
                "Quyền `FILE` cho phép đọc/ghi file trên server qua SQL; quyền `SUPER`, `PROCESS`, `SHUTDOWN` là quyền quản trị hệ thống không dành cho ứng dụng."
            ),
            recommendation=(
                "Thu hồi (`REVOKE FILE, SUPER, PROCESS, SHUTDOWN`) khỏi tất cả các tài khoản kết nối từ ứng dụng web/backend."
            ),
            file_patterns=SQL_FILES,
            regex_patterns=[
                re.compile(r"GRANT\s+[^;]*\b(FILE|SUPER|PROCESS|SHUTDOWN)\b[^;]*ON\s+", re.IGNORECASE),
            ],
        ),
        Rule(
            id="SQL-SCH-004",
            title="Sử dụng hàm băm yếu (MD5 / SHA1) hoặc lưu mật khẩu plaintext trực tiếp trong câu lệnh SQL",
            category=Category.SCHEMA,
            severity=Severity.HIGH,
            penalty=14,
            cwe="CWE-328",
            description=(
                "Sử dụng hàm `MD5()` hoặc `SHA1()` trong SQL để băm mật khẩu người dùng rất dễ bị bẻ khóa bằng Rainbow Table hoặc GPU."
            ),
            recommendation=(
                "Băm mật khẩu ở tầng ứng dụng bằng thuật toán chuyên dụng như `bcrypt`, `Argon2id`, hoặc `PBKDF2` trước khi lưu vào DB."
            ),
            file_patterns=SQL_FILES + CODE_FILES,
            regex_patterns=[
                re.compile(r"\b(MD5|SHA1)\s*\(\s*['\"]?[a-zA-Z0-9_$@.{}\[\]'\"-]*pass", re.IGNORECASE),
                re.compile(r"INSERT\s+INTO\s+[`'\"]?(users|accounts|admins)[`'\"]?[^;]*\b(MD5|SHA1)\s*\(", re.IGNORECASE),
            ],
        ),
        Rule(
            id="SQL-SCH-005",
            title="Stored Procedure / Dynamic SQL ghép chuỗi trực tiếp (PREPARE / EXEC / EXECUTE IMMEDIATE)",
            category=Category.SCHEMA,
            severity=Severity.HIGH,
            penalty=14,
            cwe="CWE-89",
            description=(
                "Trong file `.sql`, việc dùng `CONCAT()` ghép tham số vào câu lệnh động (`PREPARE stmt FROM @sql` hoặc `EXEC(@sql)`) gây ra lỗi Second-Order SQL Injection."
            ),
            recommendation=(
                "Sử dụng tham số `USING @param` với dấu `?` trong câu lệnh `PREPARE`, hoặc dùng `sp_executesql` có khai báo tham số thay vì ghép chuỗi `CONCAT`."
            ),
            file_patterns=SQL_FILES,
            regex_patterns=[
                re.compile(r"SET\s+@\w+\s*=\s*CONCAT\s*\(\s*['\"]\s*(SELECT|INSERT|UPDATE|DELETE|DROP)\b", re.IGNORECASE),
                re.compile(r"EXECUTE\s+IMMEDIATE\s+.*\|\|", re.IGNORECASE),
            ],
        ),

        # =====================================================================
        # 4. LỖ HỔNG SQL INJECTION TRONG CODE (Category.INJECTION)
        # =====================================================================
        Rule(
            id="SQL-INJ-001",
            title="SQL Injection qua Python f-string / .format() / toán tử %",
            category=Category.INJECTION,
            severity=Severity.CRITICAL,
            penalty=20,
            cwe="CWE-89",
            description=(
                "Câu lệnh SQL được tạo bằng Python `f\"SELECT ... {var}\"`, `\".format()\"` hoặc `\"%s\" % var` truyền trực tiếp biến vào chuỗi truy vấn, "
                "cho phép kẻ tấn công chèn mã độc SQL tùy ý."
            ),
            recommendation=(
                "Sử dụng Parameterized Queries: `cursor.execute(\"SELECT * FROM users WHERE id = %s\", (user_id,))` hoặc `(\"SELECT ... WHERE id = ?\", (user_id,))`."
            ),
            file_patterns=["*.py"],
            regex_patterns=[
                re.compile(r"\b[fF]\"\s*(SELECT|INSERT\s+INTO|UPDATE\s+\w+\s+SET|DELETE\s+FROM|DROP\s+TABLE)\b[^\"]*\{[^}]+\}", re.IGNORECASE),
                re.compile(r"\b[fF]'\s*(SELECT|INSERT\s+INTO|UPDATE\s+\w+\s+SET|DELETE\s+FROM|DROP\s+TABLE)\b[^']*\{[^}]+\}", re.IGNORECASE),
                re.compile(r"['\"]\s*(SELECT|INSERT\s+INTO|UPDATE\s+\w+\s+SET|DELETE\s+FROM)\b.*['\"]\s*\.format\s*\(", re.IGNORECASE),
                re.compile(r"\.(execute|raw|extra)\s*\(\s*[fF](['\"]).*\{[^}]+\}.*\2", re.IGNORECASE),
                re.compile(r"\.(execute|raw)\s*\(\s*(['\"])\s*(SELECT|INSERT|UPDATE|DELETE)\b.*%s.*\2\s*%\s*", re.IGNORECASE),
            ],
        ),
        Rule(
            id="SQL-INJ-002",
            title="SQL Injection qua phép cộng chuỗi (+) trong câu lệnh SQL",
            category=Category.INJECTION,
            severity=Severity.CRITICAL,
            penalty=20,
            cwe="CWE-89",
            description=(
                "Ghép nối trực tiếp biến người dùng bằng phép cộng chuỗi (`\"SELECT * FROM ... WHERE x = '\" + input`) là nguyên nhân phổ biến nhất dẫn đến SQL Injection."
            ),
            recommendation=(
                "Thay thế hoàn toàn phép cộng chuỗi trong SQL bằng Prepared Statements / Parameterized Queries (`?`, `$1`, `:param`, `%s`)."
            ),
            file_patterns=CODE_FILES,
            regex_patterns=[
                re.compile(r"['\"]\s*(SELECT\s+.+\s+FROM|INSERT\s+INTO|UPDATE\s+\w+\s+SET|DELETE\s+FROM)\b[^'\"]*['\"]\s*\+\s*[a-zA-Z_$][a-zA-Z0-9_$.(\[\])]*", re.IGNORECASE),
                re.compile(r"\.(query|execute|raw|exec|prepareStatement|createQuery)\s*\(\s*['\"][^'\"]*\b(SELECT|INSERT|UPDATE|DELETE|WHERE)\b[^'\"]*['\"]\s*\+", re.IGNORECASE),
            ],
        ),
        Rule(
            id="SQL-INJ-003",
            title="SQL Injection qua JavaScript/TypeScript Template Literal (`SELECT ... ${var}`)",
            category=Category.INJECTION,
            severity=Severity.CRITICAL,
            penalty=20,
            cwe="CWE-89",
            description=(
                "Sử dụng chuỗi nội suy Backtick `` `SELECT ... ${req.query.id}` `` trong JS/TS truyền thẳng giá trị chưa qua xử lý vào câu lệnh SQL."
            ),
            recommendation=(
                "Sử dụng mảng tham số: `db.query('SELECT * FROM users WHERE id = ?', [id])` hoặc `pool.query('SELECT * FROM users WHERE id = $1', [id])`."
            ),
            file_patterns=["*.js", "*.ts", "*.jsx", "*.tsx"],
            regex_patterns=[
                re.compile(r"`\s*(SELECT\s+[\s\S]*?FROM|INSERT\s+INTO|UPDATE\s+\w+\s+SET|DELETE\s+FROM)\b[^`]*\$\{[^}]+\}[^`]*`", re.IGNORECASE),
            ],
        ),
        Rule(
            id="SQL-INJ-004",
            title="SQL Injection trong PHP qua nội suy biến hoặc nối chuỗi ($mysqli->query / mysql_query)",
            category=Category.INJECTION,
            severity=Severity.CRITICAL,
            penalty=20,
            cwe="CWE-89",
            description=(
                "Truyền trực tiếp biến `$var` hoặc `$_GET`/`$_POST` vào câu lệnh SQL trong PHP (`\"SELECT * FROM users WHERE id = $id\"` hoặc `. $_POST[...]`)."
            ),
            recommendation=(
                "Sử dụng PDO hoặc MySQLi Prepared Statements: `$stmt = $pdo->prepare('SELECT * FROM users WHERE id = :id'); $stmt->execute(['id' => $id]);`."
            ),
            file_patterns=["*.php"],
            regex_patterns=[
                re.compile(r"\"\s*(SELECT\s+.+\s+FROM|INSERT\s+INTO|UPDATE\s+\w+\s+SET|DELETE\s+FROM)\b[^\"]*\$[a-zA-Z_\[\]'\"0-9>-]+", re.IGNORECASE),
                re.compile(r"['\"]\s*(SELECT\s+.+\s+FROM|INSERT\s+INTO|UPDATE\s+\w+\s+SET|DELETE\s+FROM)\b[^'\"]*['\"]\s*\.\s*\$[a-zA-Z_]", re.IGNORECASE),
            ],
        ),
        Rule(
            id="SQL-INJ-005",
            title="Tắt giả lập Prepared Statements an toàn hoặc dùng Raw Query không tham số trong ORM",
            category=Category.INJECTION,
            severity=Severity.HIGH,
            penalty=12,
            cwe="CWE-89",
            description=(
                "Sử dụng ` sqlalchemy.text()` hoặc `sequelize.literal()` / `Prisma.$queryRawUnsafe()` kèm chuỗi động làm mất cơ chế bảo vệ chống SQLi của ORM."
            ),
            recommendation=(
                "Sử dụng `text(\"SELECT * FROM users WHERE id = :id\").bindparams(id=user_id)` hoặc `$queryRaw` với tagged template an toàn."
            ),
            file_patterns=CODE_FILES,
            regex_patterns=[
                re.compile(r"(\$queryRawUnsafe|\$executeRawUnsafe|sequelize\.literal)\s*\(\s*([fF]?['\"`].*(\$\{|\+|format)|[a-zA-Z_])", re.IGNORECASE),
                re.compile(r"\btext\s*\(\s*[fF]['\"][^'\"]*\{[^}]+\}", re.IGNORECASE),
            ],
        ),
        Rule(
            id="SQL-INJ-006",
            title="Bật chế độ Debug SQL / Echo SQL Query ra log hoặc giao diện lỗi",
            category=Category.CONFIG,
            severity=Severity.LOW,
            penalty=4,
            cwe="CWE-209",
            description=(
                "Bật `echo=True` trong SQLAlchemy hoặc `APP_DEBUG=true` / `mysqli_error()` hiển thị chi tiết câu lệnh SQL và cấu trúc bảng khi xảy ra lỗi, "
                "giúp kẻ tấn công dễ dàng khai thác Error-based SQL Injection."
            ),
            recommendation=(
                "Đặt `echo=False` trên môi trường Production và không trả về thông báo lỗi SQL chi tiết (`mysql_error`, `pg_last_error`) cho người dùng cuối."
            ),
            file_patterns=CONFIG_FILES,
            regex_patterns=[
                re.compile(r"create_engine\s*\([^)]*\becho\s*=\s*True\b", re.IGNORECASE),
                re.compile(r"\b(mysqli_error|mysql_error|pg_last_error)\s*\(", re.IGNORECASE),
            ],
        ),
    ]
    return rules
