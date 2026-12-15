# سرور EF Persian — نسخه پایه یکپارچه

این بسته، **کد سرور** EF Persian است؛ فایل APK و رابط Flutter داخل آن نیست. APIها برای اتصال اپ Flutter آماده شده‌اند. این نسخه روی Worker تستی مستقل اجرا می‌شود و به Workerها یا دیتابیس‌های قبلی دست نمی‌زند.

## امکانات موجود

- ثبت‌نام، ورود، خروج و نشست ماندگار
- نام کاربری یکتا و رزرو نام `efootball`
- پروفایل، دنبال‌کردن و شمارنده دنبال‌کننده‌ها
- فید عمومی و فید دنبال‌شده‌ها
- ثبت ویدیو، لایک و بازدید (بازدید کاربر واردشده برای هر ویدیو حداکثر یک‌بار در ۲۴ ساعت)
- گزارش حساب و ویدیو
- پنل API مدیر با گزارش‌ها، حذف حساب/ویدیو، سوابق اقدامات
- اعطا/لغو تیک آبی و فهرست حساب‌های تأییدشده
- امضای امن ImageKit از سمت Worker؛ کلید خصوصی هرگز به اپ داده نمی‌شود

## محدودیت ویدیو

- حجم: کمتر از 32 MiB (نه مساوی)
- مدت: کمتر از 480 ثانیه (نه مساوی)
- فرمت‌های مجاز: MP4، WebM و MOV/QuickTime

**نکته مهم:** اپ باید پیش از آپلود، مدت واقعی و حجم فایل را از خود فایل بررسی کند. API هنگام ثبت نهایی نیز مقادیر اعلام‌شده را کنترل می‌کند، اما metadata ارسالی از کلاینت به‌تنهایی اثبات رمزنگاری‌شده مدت واقعی ویدیو نیست. برای enforcement قطعی مدت ویدیو، مرحله پردازش/اعتبارسنجی رسانه در یک سرویس مورداعتماد لازم است. همچنین محدودیت‌های پلن و تنظیمات ImageKit باید در داشبورد آن سرویس بررسی شود.

## ساختار

- `src/index.ts`: مسیرهای API و منطق احراز هویت
- `migrations/0001_initial.sql`: ساخت جداول D1
- `wrangler.test.toml`: تنظیمات Worker تستی و D1 تستی

## تنظیمات Cloudflare

در Worker با نام `ef-persian-server-test`، این موارد را تنظیم کنید:

Variables:
- `IMAGEKIT_PUBLIC_KEY`
- `IMAGEKIT_URL_ENDPOINT`
- `CORS_ORIGIN` (برای توسعه `*`؛ در انتشار، دامنه واقعی اپ/وب)
- `SESSION_DAYS` (اختیاری، پیش‌فرض 30)

Secrets:
- `IMAGEKIT_PRIVATE_KEY`
- `ADMIN_PASSWORD_HASH` (فقط Secret؛ رمز هش‌شده مدیر)

### ساخت رمز ادمین

نام کاربری مدیر از قبل `Reports` است و با migration در دیتابیس ساخته می‌شود؛ هیچ صفحه ساخت مدیر وجود ندارد. فقط Secret با نام `ADMIN_PASSWORD_HASH` را تنظیم کنید. برای ساخت مقدار آن، پس از نصب Node.js این دستور را اجرا کنید:

```bash
node scripts/hash-admin-password.mjs "یک-رمز-قوی-و-منحصربه-فرد"
```

فایل اسکریپت خروجی را به قالب PBKDF2 سازگار با Worker تبدیل می‌کند. رمز خام را در GitHub یا داخل اپ قرار ندهید. حساب `Reports` از قبل در migration درج می‌شود؛ ورود آن از همان endpoint ورود کاربران انجام می‌شود و نقش فقط از دیتابیس تعیین می‌شود.

## اجرای migration

```bash
npm install
npx wrangler d1 migrations apply ef-persian-db-test --remote --config wrangler.test.toml
```

## انتشار فقط روی Worker تستی

```bash
npm run deploy:test
```

از فایل `wrangler.toml` یا دستور انتشار Worker اصلی استفاده نکنید. این بسته فقط `wrangler.test.toml` دارد.

## آمار بازیکنان در پنل مدیر

مسیر `GET /api/v1/admin/player-stats` آمار تعداد بازیکنان، کارت‌ها و رکوردهای آماری را همراه فهرست خلاصه بازیکنان برمی‌گرداند. داده واقعی بازیکنان باید از منبع مجاز وارد شود.

## نشان تیک آبی

APIهای پروفایل، فید و حساب فعلی فیلد `is_verified` را برمی‌گردانند. اپ Flutter باید تصویر `client-assets/verified-badge.png` را کنار نام نمایشی کاربرانی که `is_verified=true` دارند نمایش دهد.

## APIهای اصلی

| Method | Path | توضیح |
|---|---|---|
| POST | `/api/v1/auth/register` | ثبت‌نام |
| POST | `/api/v1/auth/login` | ورود عادی/ادمین |
| POST | `/api/v1/auth/logout` | خروج |
| GET | `/api/v1/auth/me` | حساب فعلی |
| PATCH | `/api/v1/profile` | ویرایش پروفایل |
| GET | `/api/v1/profiles/:username` | مشاهده پروفایل |
| POST/DELETE | `/api/v1/follows/:userId` | دنبال‌کردن/لغو |
| GET | `/api/v1/feed` | فید؛ `?following=1` برای دنبال‌شده‌ها |
| POST | `/api/v1/videos/upload-auth` | دریافت امضای موقت ImageKit |
| POST | `/api/v1/videos` | ثبت metadata ویدیو پس از آپلود |
| POST | `/api/v1/videos/:id/like` | تغییر وضعیت لایک |
| POST | `/api/v1/videos/:id/view` | ثبت بازدید |
| DELETE | `/api/v1/videos/:id` | حذف ویدیوی خود کاربر |
| POST | `/api/v1/reports` | گزارش حساب/ویدیو |
| GET | `/api/v1/admin/reports` | گزارش‌های پنل |
| DELETE | `/api/v1/admin/videos/:id` | حذف ویدیوی گزارش‌شده |
| DELETE | `/api/v1/admin/users/:id` | حذف/غیرفعال‌سازی حساب |
| GET/POST/DELETE | `/api/v1/admin/verified` | فهرست، اعطا و لغو تیک آبی |
| GET | `/api/v1/admin/user-stats` | آمار کاربران و ۱۰ پیج دارای بیشترین دنبال‌کننده |\n| GET | `/api/v1/admin/audit` | سوابق اقدامات مدیر |

تمام مسیرها به‌جز health و ورود/ثبت‌نام به Bearer token نیاز دارند. مسیرهای `/admin` علاوه بر ورود، نقش `admin` را هم بررسی می‌کنند.

## جریان آپلود ImageKit

1. اپ با Bearer token به `/api/v1/videos/upload-auth` درخواست می‌زند.
2. سرور `token`، `expire`، `signature` و `publicKey` برمی‌گرداند.
3. اپ فایل را مستقیم به ImageKit می‌فرستد؛ کلید خصوصی هرگز در اپ نیست.
4. پس از موفقیت، اپ `fileId`، `url`، `size`، `duration` و `mimeType` را به `/api/v1/videos` می‌فرستد.
5. سرور metadata را کنترل و ویدیو را در فید منتشر می‌کند.

مستندات رسمی امضای آپلود ImageKit:
https://imagekit.io/docs/integration/javascript

## ملاحظات پیش از انتشار عمومی

این بسته یک پایه API قابل توسعه است، نه محصول نهایی آماده انتشار عمومی. پیش از اتصال کاربران واقعی باید:
- Flutter client ساخته و با این API یکپارچه شود.
- پردازش رسانه برای اعتبارسنجی قطعی مدت ویدیو اضافه شود.
- CORS محدود به دامنه‌های واقعی شود.
- سیاست نگهداری/حذف رسانه و حریم خصوصی نهایی شود.
- تست‌های end-to-end و آزمون بار اجرا شود.
- یک روش بازیابی امن برای حساب مدیر تعیین شود.

داده‌های بازیکنان eFootball/eFHUB در این نسخه هنوز وارد نشده‌اند؛ منبع داده مجاز و قابل اتکا باید جداگانه مشخص و adapter آن پیاده‌سازی شود.
