# طريقة الشغل على الريبو

كل جزء بيتعمل في **branch** لوحده، ويدخل على `main` عن طريق **Pull Request** بعد المراجعة.
ممنوع الرفع على `main` مباشرة.

## أول مرة بس
```bash
git clone https://github.com/MennatullahMourad/privatevote.git
cd privatevote
python -m venv .venv
.venv\Scripts\activate
pip install -r requirements.txt
```
لو ظهرت رسالة **running scripts is disabled** في PowerShell، اكتبي الأمر ده مرة واحدة:
```bash
Set-ExecutionPolicy -Scope CurrentUser RemoteSigned
```

## كل مرة تبدأي جزء جديد
```bash
git checkout main
git pull
git checkout -b اسم-الجزء          # مثال: crypto-classical
```

## بعد ما تخلصي
```bash
python -m pytest -q                # لازم مفيش أي failed
git add .
git commit -m "وصف قصير بالإنجليزي لاللي اتعمل"
git push -u origin اسم-الجزء
```
بعدها افتحي الريبو من المتصفح، واضغطي **Compare & pull request**، واكتبي وصف للي عملتيه.

## قواعد
- ما تغيّريش أسماء الدوال الموجودة في الملفات، ولا الحاجات اللي بتاخدها والحاجات اللي بترجّعها. الصفحات معتمدة عليها.
- أي خطأ في المدخلات (مفتاح غلط، نص فاضي) يطلع `ValueError` برسالة واضحة، عشان تظهر للمستخدم.
- ما ترفعيش مفاتيح أو كلمات سر أو ملفات `.env`.
