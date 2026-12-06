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

// 비밀번호를 해시로 변환. salt로 item id를 사용해 레인보우 테이블 공격 완화.
// (평문 비밀번호는 절대 저장하지 않음)
function hashPassword(password, salt) {
  return createHash("sha256").update(`${salt}:${password}`).digest("hex");
}

// 응답에 내부 필드(passwordHash)를 노출하지 않도록 정리하고 hasPassword 플래그 추가
function sanitize(item) {
  if (!item) return item;
  const { passwordHash, ...rest } = item;
  return { ...rest, hasPassword: !!passwordHash };
}

function json(statusCode, bodyObj) {
  return { statusCode, headers: CORS_HEADERS, body: JSON.stringify(bodyObj) };
}

export const handler = async (event) => {
  const method = event.requestContext?.http?.method || event.httpMethod;
  const rawPath = event.requestContext?.http?.path || event.rawPath || event.path || "";
  const pathParams = event.pathParameters || {};

  if (method === "OPTIONS") {
    return { statusCode: 200, headers: CORS_HEADERS, body: "" };
  }

  try {
    // 1. 목록 조회 (GET)
    if (method === "GET") {
      const data = await docClient.send(new ScanCommand({ TableName: TABLE_NAME }));
      const items = (data.Items || [])
        .sort((a, b) => String(b.createdAt || "").localeCompare(String(a.createdAt || "")))
        .map(sanitize);
      return { statusCode: 200, headers: CORS_HEADERS, body: JSON.stringify(items) };
    }

    // 2. 새 메시지 등록 (POST /messages)
    if (method === "POST") {
      const body = JSON.parse(event.body || "{}");
      if (!body.content || body.content.trim() === "") {
        return json(400, { error: "내용을 입력하세요." });
      }
      const id = Date.now().toString();
      const newItem = {
        id,
        nickname: body.nickname?.trim() || "익명의 학우",
        content: body.content.trim(),
        createdAt: new Date().toISOString(),
        likes: 0,
      };
      if (body.college && typeof body.college === "string") {
        newItem.college = body.college.trim();
      }
      if (body.password && String(body.password).length > 0) {
        newItem.passwordHash = hashPassword(String(body.password), id);
      }
      await docClient.send(new PutCommand({ TableName: TABLE_NAME, Item: newItem }));
      return json(201, sanitize(newItem));
    }

    // 3. 좋아요 (PATCH /messages/{id}/like)
    if (method === "PATCH" && /\/like\/?$/.test(rawPath)) {
      const id = pathParams.id;
      if (!id) return json(400, { error: "id가 필요합니다." });
      const result = await docClient.send(new UpdateCommand({
        TableName: TABLE_NAME,
        Key: { id },
        UpdateExpression: "SET likes = if_not_exists(likes, :zero) + :inc",
        ExpressionAttributeValues: { ":inc": 1, ":zero": 0 },
        ConditionExpression: "attribute_exists(id)",
        ReturnValues: "ALL_NEW",
      }));
      return json(200, sanitize(result.Attributes));
    }

    // 4. 삭제 (DELETE /messages/{id}) — 비밀번호 검증
    if (method === "DELETE") {
      const id = pathParams.id;
      if (!id) return json(400, { error: "id가 필요합니다." });
      const body = JSON.parse(event.body || "{}");
      const got = await docClient.send(new GetCommand({ TableName: TABLE_NAME, Key: { id } }));
      const item = got.Item;
      if (!item) return json(404, { error: "글을 찾을 수 없습니다." });
      if (!item.passwordHash) {
        return json(403, { error: "비밀번호가 설정되지 않은 글은 삭제할 수 없습니다." });
      }
      const given = hashPassword(String(body.password || ""), id);
      if (given !== item.passwordHash) {
        return json(403, { error: "비밀번호가 일치하지 않습니다." });
      }
      await docClient.send(new DeleteCommand({ TableName: TABLE_NAME, Key: { id } }));
      return json(200, { ok: true, id });
    }

    return { statusCode: 405, headers: CORS_HEADERS, body: "Method Not Allowed" };
  } catch (err) {
    if (err.name === "ConditionalCheckFailedException") {
      return json(404, { error: "글을 찾을 수 없습니다." });
    }
    return json(500, { error: err.message });
  }
};
