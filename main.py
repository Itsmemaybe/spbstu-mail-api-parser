import json
import requests
import urllib.parse

burp0_url = "https://mail.spbstu.ru/owa/service.svc?action=FindConversation&EP=1&ID=-74&AC=1"

burp0_cookies = {
    'X-BackEndCookie': '...',
    'ClientId': '3FC4DC55870B48C0BADF232B246937DE',
    'X-OWA-JS-PSD': '1',
    'FedAuth': '...',
    'FedAuth1': '...',
    'UC': 'ae89b0034c6b4c869fb2bd4de5f4a315',
    'TimeWindow': '...',
    'TimeWindowKey': '...',
    'TimeWindowIV': '...',
    'TimeWindowSig': '...',
    'X-OWA-CANARY': 'ps6cePJE8kKjytnFo6wXV4D5KzDl_N0IOsGEne52P2reSFKZrNces-Xr6U2GmX5SzHUYF2N1rlw'
}

burp0_headers_new = "..."  # URL-encoded JSON

# Фильтры
filter_author = "Александрова"
filter_subject = ""
filter_date = ""
filter_text = ""

max_per_page = 200
offset = 0
total_loaded = 0
i = 1

while True:
    # Декодируем строку
    json_text = urllib.parse.unquote(burp0_headers_new)
    json_data = json.loads(json_text)

    # Обновляем параметры пагинации
    json_data["Body"]["Paging"]["Offset"] = offset
    json_data["Body"]["Paging"]["MaxEntriesReturned"] = max_per_page

    # Кодируем обратно
    new_url_data = urllib.parse.quote(
        json.dumps(json_data, separators=(',', ':'))
    )

    burp0_headers = {
        "Sec-Ch-Ua-Platform": "\"Windows\"",
        "Sec-Ch-Ua": "\"Not=A?Brand\";v=\"24\", \"Chromium\";v=\"140\"",
        "Sec-Ch-Ua-Mobile": "?0",
        "X-Requested-With": "XMLHttpRequest",
        "Content-Type": "application/json; charset=UTF-8",
        "X-Owa-Actionname": "Browse_All",
        "X-Owa-Correlationid": "3FC4DC55870B48C0BADF232B246937DE_175888047573826",
        "Action": "FindConversation",
        "Accept-Language": "ru-RU,ru;q=0.9",
        "X-Owa-Canary": "ps6cePJE8kKjytnFo6wXV4D5KzDl_N0IOsGEne52P2reSFKZrNces-Xr6U2GmX5SzHUYF2N1rlw.",
        "X-Owa-Attempt": "1",
        "X-Owa-Clientbuildversion": "15.2.1258.34",
        "X-Owa-Urlpostdata": new_url_data,
        "X-Owa-Clientbegin": "2025-09-26T09:54:35.738",
        "User-Agent": "Mozilla/5.0 (Windows NT 10.0; Win64; x64)",
        "Client-Request-Id": "3FC4DC55870B48C0BADF232B246937DE_175888047573826",
        "X-Owa-Actionid": "-86",
        "Accept": "*/*",
        "Origin": "https://mail.spbstu.ru",
        "Sec-Fetch-Site": "same-origin",
        "Sec-Fetch-Mode": "cors",
        "Sec-Fetch-Dest": "empty",
        "Accept-Encoding": "gzip, deflate, br",
        "Priority": "u=1, i"
    }

    # Отправка запроса
    response = requests.post(
        burp0_url,
        headers=burp0_headers,
        cookies=burp0_cookies
    )

    if response.status_code != 200:
        print("Ошибка при получении писем:", response.status_code)
        break

    try:
        data = response.json()
    except json.JSONDecodeError:
        print("Ошибка при парсинге JSON.")
        print(response.text)
        break

    total_expected = data.get("Body", {}).get("TotalConversationsInView", 0)
    conversations = data.get("Body", {}).get("Conversations", [])

    if not conversations:
        print("Нет входящих писем.")
        break

    for conv in conversations:
        conversation_topic = conv.get('ConversationTopic', "")
        senders = conv.get('UniqueSenders', [])
        delivery_time = conv.get('LastDeliveryTime', "")
        preview = conv.get('Preview', "")
        attachments = conv.get('HasAttachments', False)

        # Фильтрация
        if filter_author and not any(
            filter_author.lower() in sender.lower() for sender in senders
        ):
            continue

        if filter_subject and filter_subject.lower() not in conversation_topic.lower():
            continue

        if filter_date and filter_date not in delivery_time:
            continue

        if filter_text and filter_text.lower() not in preview.lower():
            continue

        # Вывод
        print(f"\nПисьмо #{i}")
        print(f"Автор(ы): {', '.join(senders)}")
        print(f"Тема: {conversation_topic}")
        print(f"Дата: {delivery_time}")
        print(f"Предпросмотр: {preview[:100]}...")
        print(f"Вложений: {'Да' if attachments else 'Нет'}")

        i += 1

    total_loaded += len(conversations)
    offset += max_per_page

    # Проверка окончания
    if total_loaded >= total_expected:
        break