// Netlify serverless function — proxies AI chat requests to Google Gemini.
// The API key stays here on the server and is never exposed to the browser.
//
// Setup:
// 1. Get a free API key at https://aistudio.google.com/apikey
// 2. In Netlify: Site settings -> Environment variables -> add GEMINI_API_KEY
// 3. Redeploy the site.

exports.handler = async (event) => {
  console.log('chat function invoked, method:', event.httpMethod);

  if (event.httpMethod !== 'POST') {
    return { statusCode: 405, body: JSON.stringify({ error: 'Method not allowed' }) };
  }

  const apiKey = process.env.GEMINI_API_KEY;
  if (!apiKey) {
    console.error('GEMINI_API_KEY is missing from environment');
    return {
      statusCode: 500,
      body: JSON.stringify({ error: 'GEMINI_API_KEY is not configured on the server.' })
    };
  }
  console.log('API key present, length:', apiKey.length);

  let payload;
  try {
    payload = JSON.parse(event.body || '{}');
  } catch (e) {
    console.error('Failed to parse request body:', e.message);
    return { statusCode: 400, body: JSON.stringify({ error: 'Invalid JSON body' }) };
  }

  const { message, history = [], context = '', language = 'русском' } = payload;
  if (!message || typeof message !== 'string') {
    return { statusCode: 400, body: JSON.stringify({ error: 'Missing "message" field' }) };
  }

  // Build Gemini "contents" array: system-style instructions go in the first user turn,
  // followed by prior turns, followed by the new question.
  const systemPreamble =
    `Ты — AI-помощник панели мониторинга электросети AIPOWER в Ташкенте. ` +
    `Отвечай кратко и по делу, на ${language} языке. ` +
    `Используй только следующие актуальные данные сети, не выдумывай числа:\n\n${context}\n\n` +
    `Если вопрос не связан с энергосетью — отвечай как обычный полезный ассистент.`;

  const contents = [
    { role: 'user', parts: [{ text: systemPreamble }] },
    { role: 'model', parts: [{ text: 'Понял, готов отвечать на основе этих данных.' }] },
  ];

  for (const turn of history.slice(-10)) {
    if (!turn || !turn.text) continue;
    contents.push({
      role: turn.role === 'model' ? 'model' : 'user',
      parts: [{ text: String(turn.text).slice(0, 2000) }]
    });
  }

  contents.push({ role: 'user', parts: [{ text: message.slice(0, 2000) }] });

  try {
    console.log('Calling Gemini API...');
    const resp = await fetch(
      `https://generativelanguage.googleapis.com/v1beta/models/gemini-3.5-flash-lite:generateContent?key=${apiKey}`,
      {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({
          contents,
          generationConfig: { temperature: 0.4, maxOutputTokens: 500 }
        })
      }
    );
    console.log('Gemini API responded with status:', resp.status);

    if (!resp.ok) {
      const errText = await resp.text();
      console.error('Gemini API error body:', errText.slice(0, 1000));
      return { statusCode: 502, body: JSON.stringify({ error: 'Gemini API error', detail: errText.slice(0, 500) }) };
    }

    const data = await resp.json();
    const reply =
      data?.candidates?.[0]?.content?.parts?.map(p => p.text).join('') ||
      'Не удалось получить ответ от модели.';
    console.log('Reply length:', reply.length);

    return {
      statusCode: 200,
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ reply })
    };
  } catch (e) {
    console.error('Unhandled error calling Gemini:', e.message, e.stack);
    return { statusCode: 500, body: JSON.stringify({ error: 'Server error', detail: String(e) }) };
  }
};
