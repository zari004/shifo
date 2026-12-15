[Shifo demosini ochish](https://zari004.github.io/shifo/)

GitHub Pages demo versiyasida faqat uydirma ma’lumot kiriting. Istalgan kishi sinov hujjati yarata oladi. Shifrlangan ma’lumot havolada saqlanadi. Olti xonali kodni oflayn topish mumkin. Urinishlar va muddat cheklanmagan. Quyidagi yo‘riqnoma Flask serveriga tegishli.

# Shifo — sinov loyihasi

Ubuntu, Python 3.11+, fonts-dejavu-core. Boshqa tizimda FONT orqali DejaVuSans.ttf faylining to‘liq yo‘lini ko‘rsating.

Arxivni ochib, terminalda shu papkaga o‘ting.

    python3 -m venv .venv
    source .venv/bin/activate
    python -m pip install -r requirements.txt
    read -rsp "Kamida 12 belgili parol kiriting " STAFF_PASSWORD
    export STAFF_PASSWORD
    python app.py

http://localhost:8000 manziliga admin va tanlagan parolingiz bilan kiring. Faqat uydirma ma’lumot kiriting. QR yonidagi kodni darhol yozib oling. Uni qayta ko‘rish imkoni yo‘q. Kodni QR bilan birga yubormang.

Mahalliy havola shu kompyuterda ishlaydi. Telefon uchun serverda HTTPS domen, teskari proksi va ishlab chiqarish uchun WSGI serveri (masalan, gunicorn app:app -b 127.0.0.1:8000) kerak. Gunicorn alohida o‘rnatiladi. Hujjat yaratishdan oldin BASE_URL muhit o‘zgaruvchisiga domenni https:// bilan, oxirida / belgisiz yozing. Proksi Origin sarlavhasini saqlasin. URL manzillarni jurnallarga yozishni o‘chiring.

PDF va kalit private papkasida. Papkani ommaga ochmang. Havola 30 kundan so‘ng yopiladi, eski yozuvlar navbatdagi hujjat yaratilganda o‘chiriladi. Sinovda bitta umumiy xodim hisobi mavjud. Haqiqiy bemorlar uchun alohida xodim hisoblari, kirish cheklovlari, audit, kalitni bazadan alohida saqlash, zaxira nusxalari, saqlash muddatlari va tibbiy ma’lumotlarni himoyalash talablarini tekshiring. Rasmiy blank va elektron imzo ulanmagan.

Avtomatik sinov uchun alohida bo‘sh papkada loyiha nusxasini ishlating. poppler-utils va python -m pip install zxing-cpp kerak. python test_flow.py sinov yozuvini yaratadi.
