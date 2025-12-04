const express = require('express');
const cors = require('cors');
require('dotenv').config();

const app = express();
const PORT = process.env.PORT || 3001;

// CORS 설정
app.use(cors({
  origin: [
    'http://localhost:3000',
    'https://linkda-kr.web.app',
    'https://linkda-kr.firebaseapp.com',
    'https://linkda.kr',
    'https://www.linkda.kr'
  ],
  methods: ['GET', 'POST'],
  credentials: true
}));

app.use(express.json());

// 위협 유형 한글 변환
const threatTypeLabels = {
  MALWARE: '멀웨어',
  SOCIAL_ENGINEERING: '피싱/사회공학',
  UNWANTED_SOFTWARE: '원치 않는 소프트웨어',
  POTENTIALLY_HARMFUL_APPLICATION: '잠재적 유해 앱',
  THREAT_TYPE_UNSPECIFIED: '알 수 없는 위협',
};

// Health check
app.get('/', (req, res) => {
  res.json({ status: 'ok', message: 'Linkda API Server' });
});

// URL 안전성 검사 (Google Safe Browsing)
app.post('/check-url', async (req, res) => {
  try {
    const { url } = req.body;

    if (!url || typeof url !== 'string') {
      return res.status(400).json({ error: 'URL이 필요합니다.' });
    }

    // URL 형식 검증
    try {
      new URL(url);
    } catch {
      return res.status(400).json({ error: '유효하지 않은 URL 형식입니다.' });
    }

    const apiKey = process.env.GOOGLE_SAFE_BROWSING_API_KEY;

    // API 키가 없으면 검사 건너뛰기
    if (!apiKey) {
      console.warn('Google Safe Browsing API key not configured.');
      return res.json({ safe: true });
    }

    const response = await fetch(
      `https://safebrowsing.googleapis.com/v4/threatMatches:find?key=${apiKey}`,
      {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({
          client: { clientId: 'linkda', clientVersion: '1.0.0' },
          threatInfo: {
            threatTypes: [
              'MALWARE',
              'SOCIAL_ENGINEERING',
              'UNWANTED_SOFTWARE',
              'POTENTIALLY_HARMFUL_APPLICATION',
            ],
            platformTypes: ['ANY_PLATFORM'],
            threatEntryTypes: ['URL'],
            threatEntries: [{ url }],
          },
        }),
      }
    );

    if (!response.ok) {
      console.error('Safe Browsing API error:', response.status, await response.text());
      return res.json({ safe: true, error: 'API 호출 실패' });
    }

    const data = await response.json();

    if (data.matches && data.matches.length > 0) {
      const threats = data.matches.map(
        (match) => threatTypeLabels[match.threatType] || match.threatType
      );
      return res.json({ safe: false, threats: [...new Set(threats)] });
    }

    res.json({ safe: true });
  } catch (error) {
    console.error('URL check error:', error);
    res.status(500).json({ error: '검사 중 오류가 발생했습니다.' });
  }
});

// OG 메타데이터 가져오기
app.post('/og', async (req, res) => {
  try {
    const { url } = req.body;

    if (!url) {
      return res.status(400).json({ error: 'URL is required' });
    }

    // URL fetch with timeout
    const controller = new AbortController();
    const timeoutId = setTimeout(() => controller.abort(), 5000);

    const response = await fetch(url, {
      signal: controller.signal,
      headers: {
        'User-Agent': 'Mozilla/5.0 (compatible; Linkda/1.0; +https://linkda.kr)',
        'Accept': 'text/html,application/xhtml+xml',
      },
    });

    clearTimeout(timeoutId);

    if (!response.ok) {
      return res.json({
        ogTitle: null,
        ogDescription: null,
        ogImage: null,
        ogSiteName: null,
        favicon: null,
      });
    }

    const html = await response.text();
    const metadata = parseOGMetadata(html, url);

    res.json(metadata);
  } catch (error) {
    console.error('OG fetch error:', error);
    res.json({
      ogTitle: null,
      ogDescription: null,
      ogImage: null,
      ogSiteName: null,
      favicon: null,
    });
  }
});

function parseOGMetadata(html, baseUrl) {
  const getMetaContent = (property) => {
    const ogMatch = html.match(
      new RegExp(`<meta[^>]*property=["']${property}["'][^>]*content=["']([^"']*)["']`, 'i')
    );
    if (ogMatch) return ogMatch[1];

    const ogMatch2 = html.match(
      new RegExp(`<meta[^>]*content=["']([^"']*)["'][^>]*property=["']${property}["']`, 'i')
    );
    if (ogMatch2) return ogMatch2[1];

    const nameMatch = html.match(
      new RegExp(`<meta[^>]*name=["']${property}["'][^>]*content=["']([^"']*)["']`, 'i')
    );
    if (nameMatch) return nameMatch[1];

    const nameMatch2 = html.match(
      new RegExp(`<meta[^>]*content=["']([^"']*)["'][^>]*name=["']${property}["']`, 'i')
    );
    if (nameMatch2) return nameMatch2[1];

    return null;
  };

  const getTitleTag = () => {
    const match = html.match(/<title[^>]*>([^<]*)<\/title>/i);
    return match ? match[1].trim() : null;
  };

  const getDescriptionMeta = () => getMetaContent('description');

  const getFavicon = () => {
    const iconMatch = html.match(
      /<link[^>]*rel=["'](?:icon|shortcut icon)["'][^>]*href=["']([^"']*)["']/i
    );
    if (iconMatch) {
      const iconUrl = iconMatch[1];
      if (iconUrl.startsWith('//')) return `https:${iconUrl}`;
      if (iconUrl.startsWith('/')) {
        const urlObj = new URL(baseUrl);
        return `${urlObj.origin}${iconUrl}`;
      }
      if (!iconUrl.startsWith('http')) {
        const urlObj = new URL(baseUrl);
        return `${urlObj.origin}/${iconUrl}`;
      }
      return iconUrl;
    }
    const urlObj = new URL(baseUrl);
    return `${urlObj.origin}/favicon.ico`;
  };

  const resolveImageUrl = (imageUrl) => {
    if (!imageUrl) return null;
    if (imageUrl.startsWith('//')) return `https:${imageUrl}`;
    if (imageUrl.startsWith('/')) {
      const urlObj = new URL(baseUrl);
      return `${urlObj.origin}${imageUrl}`;
    }
    if (!imageUrl.startsWith('http')) {
      const urlObj = new URL(baseUrl);
      return `${urlObj.origin}/${imageUrl}`;
    }
    return imageUrl;
  };

  return {
    ogTitle: getMetaContent('og:title') || getTitleTag(),
    ogDescription: getMetaContent('og:description') || getDescriptionMeta(),
    ogImage: resolveImageUrl(getMetaContent('og:image')),
    ogSiteName: getMetaContent('og:site_name'),
    favicon: getFavicon(),
  };
}

app.listen(PORT, () => {
  console.log(`Linkda API server running on port ${PORT}`);
});
