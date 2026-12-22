# Quản lý kho xưởng giày – bản hoàn chỉnh (frontend + backend)

## Chạy

```bash
npm install
npm test            # 22 kiểm thử tự động (quyền, nhập kho, bán hàng, sản xuất, di chuyển dữ liệu)
npm start           # http://localhost:3000
```

**Lần chạy đầu với CSDL trống**: hệ thống tạo tài khoản `chuxuong` với mật khẩu ngẫu nhiên, in ra console **một lần duy nhất** và bắt đổi mật khẩu khi đăng nhập.

### Giữ dữ liệu cũ
CSDL nay nằm ở `data/xuong-giay.sqlite` (không còn ở thư mục gốc). Chép file cũ `xuong-giay.sqlite` (cùng `-wal`, `-shm` nếu có) vào `data/`, rồi chạy `npm start`. Khi khởi động hệ thống tự:
- bỏ ràng buộc `CHECK(role IN ...)` để thêm được vai trò mới (chuyển bảng `users`, giữ nguyên tài khoản);
- xóa `userAccount` (mật khẩu chữ thường) và `currentRole` khỏi dữ liệu nghiệp vụ;
- **bắt đổi mật khẩu** các tài khoản đang dùng mật khẩu mặc định/yếu (`123456`, `password123`...).

Quên mật khẩu chủ xưởng: `node scripts/reset-password.js chuxuong "MatKhauMoi123"`.

## 4 vai trò

| | Chủ xưởng | Quản lý kho | Sản xuất | Bán hàng |
|---|---|---|---|---|
| Phân hệ thấy | tất cả (chủ yếu để xem và xác nhận) | Dashboard, Danh mục, Kho, Đề nghị nhập, Sản xuất | Dashboard, BOM, Sản xuất | Dashboard, Bán hàng, Đề nghị nhập |
| Nguyên vật liệu | toàn quyền | thêm/sửa (không sửa giá, tồn) | – | – |
| Mẫu giày, đối tác | toàn quyền | – | – | – |
| BOM | toàn quyền | – | chỉ xem | – |
| Lệnh sản xuất | chỉ xem | xuất NVL, nhập thành phẩm | tạo, hủy, báo hoàn thành | – |
| Nhập kho trực tiếp (không qua phiếu) | chỉ qua ghi đè khẩn cấp | – | – | – |
| Phiếu đề nghị nhập | duyệt/từ chối, hủy (không lập, không nhập phiếu mua, không nhận hàng) | lập, nhận hàng, hủy phiếu của mình | – | nhập phiếu mua (NCC, đơn giá, thanh toán) |
| Đơn bán hàng | chỉ xem | – | – | tạo đơn (đúng giá niêm yết), chỉ thấy đơn của mình |
| Thu chi | có | – | – | – |
| Người dùng, nhật ký, nạp/xóa dữ liệu | có | – | – | – |

Luồng sản xuất: **Sản xuất tạo lệnh → Thủ kho xuất NVL → Sản xuất báo hoàn thành → Thủ kho nhập thành phẩm.** Hai người khác nhau nên đối chiếu được hao hụt.

**Quy trình nhập vật liệu khi kho cạn:** Thủ kho lập đề nghị (Chờ duyệt) → Chủ xưởng duyệt hoặc từ chối, có thể chỉnh số lượng (Đã duyệt) → Bán hàng nhập phiếu mua: nhà cung cấp, đơn giá, trả ngay hoặc mua chịu (Đã đặt mua) → Thủ kho nhận hàng, nhập kho (Đã nhập kho). Tồn kho, chi tiền và công nợ nhà cung cấp chỉ phát sinh khi nhận hàng, do server tính. Bán hàng chỉ thấy phiếu sau khi chủ xưởng đã duyệt.

**Cảnh báo và báo cáo thông minh:** cảnh báo cạn vật liệu kèm gợi ý số lượng và nút lập đề nghị, lệnh sản xuất thiếu vật tư, hao hụt trên 5%, khách nợ quá 30/60 ngày, quỹ âm, tháng chi vượt thu, nợ phải trả lớn hơn tiền quỹ, mẫu giày bán dưới giá vốn hoặc biên lãi dưới 15%. Mỗi vai trò chỉ nhận cảnh báo từ dữ liệu được xem. Báo cáo mới: *Lãi lỗ theo mẫu giày* (lọc kỳ, xuất CSV) và *Công nợ và dòng tiền*. Đã sửa lỗi chuyển tab báo cáo.

**Chủ xưởng chỉ xem, nhận thông báo và xác nhận.** Chủ xưởng không làm nghiệp vụ hằng ngày (nhập kho, lập đề nghị, nhập phiếu mua, nhận hàng, bán hàng, thao tác lệnh sản xuất) để nhân viên đối chiếu lẫn nhau và nhật ký ghi đúng người làm. Chủ xưởng vẫn duyệt phiếu, quản lý danh mục, giá chuẩn, BOM, người dùng, thu chi và xem mọi báo cáo.

**Ghi đè khẩn cấp:** khi nhân viên vắng, chủ xưởng bấm nút "Ghi đè khẩn cấp" trên thanh trên cùng, nhập lý do (ít nhất 5 ký tự) vào bảng hiện ra thì làm thay được. Bảng này cũng hiển thị lịch sử bật, tắt và các thao tác ghi đè. Server kiểm tra lý do ở từng thao tác và ghi dòng `override` vào nhật ký (người làm, thao tác, lý do). Nhân viên không ghi đè được. Danh sách quyền ghi đè nằm ở `OVERRIDE_PERMISSIONS` trong `lib/permissions.js`; muốn bỏ hẳn thì để danh sách này rỗng.

Muốn đổi quyền hoặc thêm vai trò: chỉ sửa `lib/permissions.js` (giao diện tự lấy menu và quyền từ `/api/me`).

## Những gì đã sửa (so với bản cũ)

**Nghiêm trọng**
1. `express.static(__dirname)` cho tải cả file `.sqlite` và `server.js` không cần đăng nhập → nay chỉ phục vụ thư mục `public/`.
2. `GET /api/data` trả toàn bộ dữ liệu cho mọi người → nay lọc theo vai trò (và theo trường: thủ kho không thấy công nợ, sản xuất không thấy giá vật tư, bán hàng chỉ thấy đơn của mình).
3. Khóa tài khoản/đổi vai trò phải đợi hết phiên 8 giờ → nay đọc lại DB ở mỗi request nên có hiệu lực ngay.
4. Mật khẩu chữ thường trong `app_data.userAccount`, mật khẩu demo hiện trên màn hình đăng nhập → đã xóa.

**Quan trọng**
5. Tồn kho, công nợ, thu chi từng do trình duyệt tự tính rồi gửi lên → nay server tự tính, kiểm tra và ghi lịch sử (nhập kho, bán hàng, 4 bước lệnh sản xuất, thu chi). Không ai ghi được số tồn/số tiền tùy ý, lịch sử kho không sửa/xóa được.
6. Thêm kiểm soát gian lận: nhập kho lệch giá chuẩn quá 20% bị chặn với thủ kho; bán hàng phải đúng giá niêm yết; không bán quá tồn, không xuất kho âm.
7. Chống chèn mã (XSS): giao diện dùng `innerHTML` nhiều chỗ, nên server từ chối `<` `>` trong dữ liệu nhập (một thủ kho không thể cài mã chạy trong trình duyệt của chủ xưởng).
8. Đổi mật khẩu thật (trước đây chỉ so sánh trên trình duyệt), mật khẩu ≥ 8 ký tự, bắt đổi khi tài khoản mới/được đặt lại, đổi xong đăng xuất thiết bị khác.
9. Giới hạn đăng nhập sai (5 lần/15 phút), phiên lưu dạng băm trong DB, cookie `HttpOnly` + `SameSite=Strict`, chống CSRF theo nguồn, CSP chặn mọi nguồn ngoài.
10. Ghi đồng thời an toàn: mỗi thao tác là một giao dịch nguyên tử, hai người cùng thao tác không còn ghi đè nhau.
11. Nhật ký thao tác (ai, làm gì, lúc nào) xem được ở phân hệ Tài khoản (chủ xưởng).

## Cấu hình (biến môi trường)

| Biến | Mặc định | Ý nghĩa |
|---|---|---|
| `PORT`, `HOST` | 3000, 0.0.0.0 | |
| `DB_PATH` | `data/xuong-giay.sqlite` | vị trí CSDL |
| `COOKIE_SECURE` | – | đặt `1` khi chạy sau HTTPS (**nên bật khi triển khai thật**) |
| `TRUST_PROXY` | – | đặt `1` khi chạy sau Nginx/Cloudflare để lấy đúng IP khi giới hạn đăng nhập |
| `STOCK_IN_PRICE_TOLERANCE` | 0.2 | dung sai giá nhập của thủ kho; `0` để tắt |
| `SALES_PRICE_MUST_MATCH_LIST` | bật | `0` cho phép bán hàng tự đổi giá bán |
| `ALLOWED_ORIGINS` | – | thêm nguồn được phép gọi API (nếu dùng tên miền khác) |

## Cấu trúc

```
server.js            định tuyến API, phiên, bảo mật HTTP
lib/permissions.js   vai trò, quyền, lọc dữ liệu theo vai trò  ← sửa quyền ở đây
lib/services.js      toàn bộ nghiệp vụ kho/bán hàng/sản xuất chạy ở server
lib/auth.js          phiên, giới hạn đăng nhập, mật khẩu
lib/db.js            CSDL, di chuyển dữ liệu cũ, giao dịch, nhật ký
public/index.html    giao diện
test/api.test.js     kiểm thử tự động
```

## Giới hạn hiện tại
- Dữ liệu nghiệp vụ vẫn lưu dạng một cột JSON (`app_data`) để giữ tương thích file cũ. Đã an toàn nhờ giao dịch nguyên tử; khi dữ liệu lớn (hàng chục nghìn dòng) nên tách thành bảng riêng.
- Giới hạn đăng nhập sai lưu trong bộ nhớ (mất khi khởi động lại, không chia sẻ giữa nhiều tiến trình).
- Chủ xưởng sửa trực tiếp số tồn được (có ghi nhật ký "Điều chỉnh" kèm người làm).
