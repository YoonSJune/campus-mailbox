import { DynamoDBClient } from "@aws-sdk/client-dynamodb";
import {
  DynamoDBDocumentClient,
  ScanCommand,
  PutCommand,
  UpdateCommand,
  GetCommand,
  DeleteCommand,
} from "@aws-sdk/lib-dynamodb";
import { createHash } from "crypto";

const client = new DynamoDBClient({});
const docClient = DynamoDBDocumentClient.from(client);
const TABLE_NAME = "Messages";

const CORS_HEADERS = {
  "Content-Type": "application/json",
  "Access-Control-Allow-Origin": "*",
  "Access-Control-Allow-Methods": "GET, POST, PATCH, DELETE, OPTIONS",
  "Access-Control-Allow-Headers": "Content-Type",
};

// 입력 제한 (화면의 maxlength와 같은 값)
const LIMITS = { nickname: 40, content: 500, password: 20 };

// 허용하는 단과대 목록. 목록 밖의 값은 거부해 화면에 임의 문자열이 들어가지 않게 한다.
const COLLEGES = new Set([
  "글로벌인문·지역대학", "사회과학대학", "법과대학", "경상대학", "경영대학",
  "창의공과대학", "소프트웨어융합대학", "자동차융합대학", "과학기술대학",
  "조형대학", "건축대학", "예술대학", "체육대학",
]);

// 화면과 같은 비속어 규칙 (화면을 거치지 않고 API로 바로 보내는 경우도 차단)
const BANNED_WORDS = [
  "시발", "씨발", "씨팔", "시팔", "병신", "개새끼", "개세끼", "새끼", "좆", "존나", "졸라",
  "미친놈", "미친년", "꺼져", "닥쳐", "지랄", "엿먹어", "창녀", "걸레",
  "ㅅㅂ", "ㅄ", "ㅂㅅ", "ㅈㄴ", "ㄱㅅㄲ", "ㅗ",
  "fuck", "shit", "bitch", "asshole", "bastard", "dick",
];
function containsBadWord(text) {
  let normalized = String(text).toLowerCase().replace(/[\s0-9!@#$%^&*()_+\-=\[\]{};:'",.<>/?\\|`~]/g, "");
  normalized = normalized.replace(/(.)\1{2,}/g, "$1");
  return BANNED_WORDS.some(word => normalized.includes(word));
}

// 비밀번호·익명 브라우저 ID는 해시로만 저장 (salt: 글 id)
function hash(value, salt) {
  return createHash("sha256").update(`${salt}:${value}`).digest("hex");
}

// 응답에서 내부 필드(passwordHash, likedBy)를 빼고 hasPassword 플래그만 남긴다
function sanitize(item) {
  if (!item) return item;
  const { passwordHash, likedBy, ...rest } = item;
  return { ...rest, hasPassword: !!passwordHash };
}

function json(statusCode, bodyObj) {
  return { statusCode, headers: CORS_HEADERS, body: JSON.stringify(bodyObj) };
}

function parseBody(event) {
  try { return JSON.parse(event.body || "{}"); } catch { return null; }
}

export const handler = async (event) => {
  const method = event.requestContext?.http?.method || event.httpMethod;
  const rawPath = event.requestContext?.http?.path || event.rawPath || event.path || "";
  const pathParams = event.pathParameters || {};

  if (method === "OPTIONS") {
    return { statusCode: 200, headers: CORS_HEADERS, body: "" };
  }

  try {
    // 1. 목록 조회 (GET /messages)
    if (method === "GET") {
      const data = await docClient.send(new ScanCommand({ TableName: TABLE_NAME }));
      const items = (data.Items || [])
        .sort((a, b) => String(b.createdAt || "").localeCompare(String(a.createdAt || "")))
        .map(sanitize);
      return { statusCode: 200, headers: CORS_HEADERS, body: JSON.stringify(items) };
    }

    // 2. 새 글 등록 (POST /messages)
    if (method === "POST") {
      const body = parseBody(event);
      if (!body) return json(400, { error: "요청 형식이 올바르지 않습니다." });
      const content = typeof body.content === "string" ? body.content.trim() : "";
      const nickname = typeof body.nickname === "string" ? body.nickname.trim() : "";
      if (!content) return json(400, { error: "내용을 입력하세요." });
      if (content.length > LIMITS.content) return json(400, { error: `내용은 ${LIMITS.content}자까지 쓸 수 있습니다.` });
      if (nickname.length > LIMITS.nickname) return json(400, { error: "닉네임이 너무 깁니다." });
      if (containsBadWord(content) || containsBadWord(nickname)) {
        return json(400, { error: "건전한 캠퍼스 문화를 위해 비속어나 비방 표현은 등록할 수 없습니다." });
      }
      let college;
      if (body.college !== undefined && body.college !== null && body.college !== "") {
        if (typeof body.college !== "string" || !COLLEGES.has(body.college)) {
          return json(400, { error: "목록에 있는 단과대만 선택할 수 있습니다." });
        }
        college = body.college;
      }
      let password;
      if (body.password !== undefined && body.password !== null && body.password !== "") {
        password = String(body.password);
        if (password.length > LIMITS.password) return json(400, { error: `비밀번호는 ${LIMITS.password}자까지 쓸 수 있습니다.` });
      }

      const id = Date.now().toString();
      const newItem = {
        id,
        nickname: nickname || "익명의 학우",
        content,
        createdAt: new Date().toISOString(),
        likes: 0,
      };
      if (college) newItem.college = college;
      if (password) newItem.passwordHash = hash(password, id);
      await docClient.send(new PutCommand({ TableName: TABLE_NAME, Item: newItem }));
      return json(201, sanitize(newItem));
    }

    // 3. 공감 (PATCH /messages/{id}/like) — 같은 브라우저 ID는 서버에서 1회만 인정
    if (method === "PATCH" && /\/like\/?$/.test(rawPath)) {
      const id = pathParams.id;
      if (!id) return json(400, { error: "id가 필요합니다." });
      const body = parseBody(event) || {};
      const clientId = typeof body.clientId === "string" ? body.clientId : "";
      if (!/^[A-Za-z0-9-]{8,64}$/.test(clientId)) {
        return json(400, { error: "공감 요청에 브라우저 식별값이 필요합니다." });
      }
      const likerHash = hash(clientId, id);
      try {
        const result = await docClient.send(new UpdateCommand({
          TableName: TABLE_NAME,
          Key: { id },
          UpdateExpression: "SET likes = if_not_exists(likes, :zero) + :inc ADD likedBy :liker",
          ConditionExpression: "attribute_exists(id) AND NOT contains(likedBy, :likerStr)",
          ExpressionAttributeValues: { ":inc": 1, ":zero": 0, ":liker": new Set([likerHash]), ":likerStr": likerHash },
          ReturnValues: "ALL_NEW",
        }));
        return json(200, sanitize(result.Attributes));
      } catch (err) {
        if (err.name !== "ConditionalCheckFailedException") throw err;
        const got = await docClient.send(new GetCommand({ TableName: TABLE_NAME, Key: { id } }));
        if (!got.Item) return json(404, { error: "글을 찾을 수 없습니다." });
        return json(409, { error: "이미 공감한 글이에요!", ...sanitize(got.Item) });
      }
    }

    // 4. 삭제 (DELETE /messages/{id}) — 비밀번호 확인
    if (method === "DELETE") {
      const id = pathParams.id;
      if (!id) return json(400, { error: "id가 필요합니다." });
      const body = parseBody(event) || {};
      const got = await docClient.send(new GetCommand({ TableName: TABLE_NAME, Key: { id } }));
      const item = got.Item;
      if (!item) return json(404, { error: "글을 찾을 수 없습니다." });
      if (!item.passwordHash) {
        return json(403, { error: "비밀번호가 설정되지 않은 글은 삭제할 수 없습니다." });
      }
      if (hash(String(body.password || ""), id) !== item.passwordHash) {
        return json(403, { error: "비밀번호가 일치하지 않습니다." });
      }
      await docClient.send(new DeleteCommand({ TableName: TABLE_NAME, Key: { id } }));
      return json(200, { ok: true, id });
    }

    return { statusCode: 405, headers: CORS_HEADERS, body: "Method Not Allowed" };
  } catch (err) {
    return json(500, { error: "서버 오류가 발생했습니다." });
  }
};
