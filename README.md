# 🛡️ RateMySQL

**RateMySQL** là một công cụ CLI mã nguồn mở giúp kiểm tra cấu hình cơ sở dữ liệu (SQL Config), rà soát phân quyền trong file `.sql`, và phát hiện các lỗ hổng **SQL Injection** phổ biến trong mã nguồn dự án. Công cụ hoạt động **100% bằng bộ quy tắc phân tích tĩnh (Static Rule Engine - Không sử dụng AI)** kèm theo **Hệ thống chấm điểm bảo mật (0–100 điểm, xếp hạng A+ đến F)** và gợi ý cách khắc phục trực tiếp trên Terminal.

---

## ✨ Tính năng nổi bật

1. **Hoạt động độc lập, không cần AI / Internet**: Sử dụng bộ 25+ quy tắc tĩnh (Static Analysis & Regex Pattern Matching) đối chiếu theo chuẩn CWE.
2. **Quét toàn diện 4 nhóm bảo mật SQL**:
   - **`DB_CONFIG` (Cấu hình Database & Kết nối)**: Kiểm tra `my.cnf`, `my.ini`, `postgresql.conf`, `docker-compose.yml` (`bind-address = 0.0.0.0`, `local_infile = 1`, `skip-grant-tables`, `secure_file_priv = ""`, tắt SSL/TLS, `multiStatements: true`, mở port `3306/5432` ra public, `sql_mode` rỗng, `echo=True`...).
   - **`CREDENTIALS_AUTH` (Xác thực & Mật khẩu)**: Kiểm tra `.env`, file config dùng tài khoản `root`/`sa`/`postgres`, mật khẩu rỗng (`MYSQL_ALLOW_EMPTY_PASSWORD`), mật khẩu yếu/mặc định (`123456`, `admin`, `password`...), hardcode chuỗi kết nối DB trong code, hoặc dùng plugin cũ `mysql_native_password`.
   - **`SQL_SCHEMA_GRANTS` (Phân quyền & Schema SQL)**: Kiểm tra các file `.sql` cấp quyền quá mức (`GRANT ALL PRIVILEGES ON *.*`, `'user'@'%'`, `WITH GRANT OPTION`, quyền `FILE`/`SUPER`), băm mật khẩu bằng `MD5()`/`SHA1()`, hoặc Stored Procedure ghép chuỗi `CONCAT` động.
   - **`SQL_INJECTION` (Lỗ hổng SQL Injection trong Code)**: Phát hiện truy vấn SQL ghép chuỗi bằng Python `f-string` / `.format()` / `%`, phép cộng chuỗi `+`, JS/TS Template Literal `` `SELECT ... ${var}` ``, PHP nối biến `$var`, hoặc gọi Raw Query không an toàn trong ORM (`$queryRawUnsafe`, `sequelize.literal`, `text(f"...")`).
3. **Hệ thống chấm điểm & Xếp hạng trực quan**:
   - Chấm điểm tổng từ **0 đến 100** và quy đổi ra hạng **A+, A, B, C, D, F**.
   - Bảng điểm chi tiết cho từng nhóm bảo mật với thanh tiến trình màu sắc trên Terminal.
   - Gợi ý cách sửa lỗi cụ thể cho từng dòng code/config bị phát hiện.
4. **Hỗ trợ tích hợp CI/CD**:
   - Cờ `--fail-under <điểm>` để chặn pipeline nếu điểm bảo mật thấp hơn ngưỡng quy định.
   - Hỗ trợ xuất báo cáo ra file **JSON** (`--json-out`) và **Markdown** (`--md-out`).
   - Hỗ trợ bỏ qua dòng hợp lệ bằng comment `# ratemysql: ignore` hoặc `-- ratemysql: ignore`.

---

## 🚀 Cài đặt & Sử dụng

### 1. Cài đặt

```bash
pip install -r requirements.txt
pip install -e .
```

*(Hoặc chạy trực tiếp bằng `python -m ratemysql` mà không cần cài đặt package).*

### 2. Tạo dự án mẫu chứa lỗi để thử nghiệm ngay

```bash
python -m ratemysql init-demo ./examples/vulnerable_sample
```

### 3. Quét và chấm điểm dự án

```bash
# Quét thư mục bất kỳ
python -m ratemysql scan ./examples/vulnerable_sample

# Quét thư mục hiện tại
python -m ratemysql scan .

# Chỉ lọc các lỗi từ mức HIGH trở lên
python -m ratemysql scan . --severity HIGH

# Xuất báo cáo ra JSON và Markdown, đồng thời kiểm tra ngưỡng điểm CI/CD >= 80
python -m ratemysql scan . --json-out report.json --md-out report.md --fail-under 80
```

### 4. Xem toàn bộ danh mục quy tắc bảo mật

```bash
python -m ratemysql rules
```

---

## 📊 Thang điểm đánh giá (Scoring System)

| Điểm số | Xếp hạng | Mức độ rủi ro | Ý nghĩa |
| :---: | :---: | :--- | :--- |
| **95 – 100** | **A+** | Rất an toàn (Excellent) | Cấu hình và mã nguồn SQL tuân thủ tốt các chuẩn bảo mật. |
| **85 – 94** | **A** | An toàn (Good) | Bảo mật tốt, chỉ có vài cảnh báo mức thấp. |
| **70 – 84** | **B** | Trung bình khá (Moderate) | Có một số điểm yếu cấu hình cần khắc phục sớm. |
| **50 – 69** | **C** | Nguy cơ cao (High Risk) | Có nhiều lỗi cấu hình hoặc phân quyền nguy hiểm. |
| **30 – 49** | **D** | Rất nguy hiểm (Critical) | Tồn tại lỗ hổng nghiêm trọng (SQLi, mật khẩu yếu, quyền root). |
| **0 – 29** | **F** | Báo động đỏ (Severe) | Hệ thống cực kỳ mất an toàn, dễ dàng bị khai thác toàn bộ. |
