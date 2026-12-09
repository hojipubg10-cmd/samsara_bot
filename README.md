# Samsara -> Telegram kanal (sodda bot)

Bot faqat kanalga yozadi: Samsara xabarlari va kamera videolari havolasi.
Bazasi yo'q, admin paneli yo'q, botga yozilgan xabarlarga javob bermaydi.

## Sozlash
1. @BotFather dan bot token oling. Botni kanalga **admin** qiling (xabar yozish huquqi bilan).
2. Kanal ID sini (`-100...`) `TELEGRAM_CHAT_ID` ga yozing.
3. Samsara token ruxsatlari (faqat o'qish): Read Vehicles, Read Assignments, Read Media Retrieval.
4. Render'da servis yarating, `.env.example` dagi qiymatlarni Environment ga kiriting.
5. Samsara > Webhooks: URL = `https://SIZNING-SERVIS.onrender.com/webhooks/samsara`, kerakli hodisalarni (Alert) tanlang. Chiqqan secret'ni `SAMSARA_WEBHOOK_SECRET` ga yozing.

## Lokal sinash
    pip install -r requirements.txt
    cp .env.example .env   # to'ldiring
    uvicorn bot:app --port 8000

## Testlar
    pip install pytest && python -m pytest tests
# samsara_bot
# samsara_bot
