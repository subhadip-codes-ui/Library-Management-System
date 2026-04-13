import crypto from "node:crypto";
import express from "express";
import path from "node:path";
import { fileURLToPath } from "node:url";
import db, {
  cleanupSessions,
  createPasswordRecord,
  hashSessionToken,
  verifyPassword
} from "./db.js";

const __filename = fileURLToPath(import.meta.url);
const __dirname = path.dirname(__filename);
const frontendDistPath = path.resolve(__dirname, "../library-frontend/dist");

const app = express();
const PORT = Number(process.env.PORT || 4000);
const SESSION_DURATION_DAYS = Number(process.env.SESSION_DURATION_DAYS || 7);
const MAX_BODY_SIZE = process.env.MAX_BODY_SIZE || "100kb";
const RATE_LIMIT_WINDOW_MS = Number(process.env.AUTH_RATE_LIMIT_WINDOW_MS || 15 * 60 * 1000);
const RATE_LIMIT_MAX_ATTEMPTS = Number(process.env.AUTH_RATE_LIMIT_MAX_ATTEMPTS || 8);
const AUTH_TOKEN_SECRET = process.env.AUTH_TOKEN_SECRET || "college-demo-library-secret-change-me";
const authAttempts = new Map();

app.disable("x-powered-by");
app.use(express.json({ limit: MAX_BODY_SIZE }));
app.use((req, res, next) => {
  res.setHeader("X-Content-Type-Options", "nosniff");
  res.setHeader("X-Frame-Options", "DENY");
  res.setHeader("Referrer-Policy", "strict-origin-when-cross-origin");
  res.setHeader("Permissions-Policy", "camera=(), microphone=(), geolocation=()");
  res.setHeader("Cross-Origin-Opener-Policy", "same-origin");
  res.setHeader("Cross-Origin-Resource-Policy", "same-origin");
  res.setHeader(
    "Content-Security-Policy",
    [
      "default-src 'self'",
      "img-src 'self' data: https://picsum.photos",
      "style-src 'self' 'unsafe-inline'",
      "script-src 'self'",
      "font-src 'self' data:",
      "connect-src 'self'",
      "object-src 'none'",
      "base-uri 'self'",
      "frame-ancestors 'none'",
      "form-action 'self'"
    ].join("; ")
  );
  next();
});

const normalizeText = (value) => (typeof value === "string" ? value.trim() : "");
const toIsoDateTime = (date) => new Date(date).toISOString();
const getSessionExpiry = () => toIsoDateTime(Date.now() + SESSION_DURATION_DAYS * 24 * 60 * 60 * 1000);
const getClientIp = (req) =>
  normalizeText(req.headers["x-forwarded-for"]?.toString().split(",")[0]) ||
  normalizeText(req.socket.remoteAddress) ||
  "unknown";

const encodeBase64Url = (value) => Buffer.from(JSON.stringify(value)).toString("base64url");
const signTokenPayload = (payload) =>
  crypto.createHmac("sha256", AUTH_TOKEN_SECRET).update(payload).digest("base64url");

const createToken = (admin) => {
  const payload = encodeBase64Url({
    adminId: admin.id,
    exp: Date.now() + SESSION_DURATION_DAYS * 24 * 60 * 60 * 1000,
    nonce: crypto.randomBytes(12).toString("hex")
  });

  return `${payload}.${signTokenPayload(payload)}`;
};

const verifySignedToken = (token) => {
  const [payload, signature] = token.split(".");
  if (!payload || !signature) {
    return null;
  }

  const expectedSignature = signTokenPayload(payload);
  const received = Buffer.from(signature);
  const expected = Buffer.from(expectedSignature);

  if (received.length !== expected.length || !crypto.timingSafeEqual(received, expected)) {
    return null;
  }

  const decoded = JSON.parse(Buffer.from(payload, "base64url").toString("utf8"));
  if (!decoded.adminId || !decoded.exp || decoded.exp <= Date.now()) {
    return null;
  }

  return decoded;
};

const rateLimitAuth = (req, res, next) => {
  const key = `${getClientIp(req)}:${req.path}`;
  const now = Date.now();
  const current = authAttempts.get(key);

  if (!current || current.resetAt <= now) {
    authAttempts.set(key, { count: 0, resetAt: now + RATE_LIMIT_WINDOW_MS });
  }

  const entry = authAttempts.get(key);
  if (entry.count >= RATE_LIMIT_MAX_ATTEMPTS) {
    const retryAfter = Math.max(1, Math.ceil((entry.resetAt - now) / 1000));
    res.setHeader("Retry-After", retryAfter.toString());
    return res.status(429).json({ message: "Too many authentication attempts. Please try again later." });
  }

  req.rateLimitKey = key;
  next();
};

const registerFailedAuthAttempt = (req) => {
  const key = req.rateLimitKey;
  if (!key) {
    return;
  }

  const entry = authAttempts.get(key);
  if (entry) {
    entry.count += 1;
  }
};

const clearFailedAuthAttempts = (req) => {
  if (req.rateLimitKey) {
    authAttempts.delete(req.rateLimitKey);
  }
};

const mapBook = (book) => ({
  id: Number(book.id),
  title: book.title,
  author: book.author,
  category: book.category,
  isbn: book.isbn,
  cover: book.cover,
  issued: Boolean(book.issued),
  issuedAt: book.issued_at,
  issuedToStudentId: book.issued_to_student_id,
  issuedToStudentName: book.issued_to_student_name ?? null
});

const mapStudent = (student) => ({
  id: Number(student.id),
  name: student.name,
  course: student.course,
  email: student.email,
  activeIssuedCount: Number(student.active_issued_count ?? 0)
});

const getTokenFromRequest = (req) => {
  const header = req.headers.authorization;
  if (!header || !header.startsWith("Bearer ")) {
    return null;
  }

  return header.slice(7).trim();
};

const getBookById = db.prepare(`
  SELECT b.*, s.name AS issued_to_student_name
  FROM books b
  LEFT JOIN students s ON s.id = b.issued_to_student_id
  WHERE b.id = ?
`);

const getStudentById = db.prepare(`
  SELECT s.*, (
    SELECT COUNT(*)
    FROM books b
    WHERE b.issued_to_student_id = s.id AND b.issued = 1
  ) AS active_issued_count
  FROM students s
  WHERE s.id = ?
`);

const authRequired = (req, res, next) => {
  const token = getTokenFromRequest(req);
  if (!token) {
    return res.status(401).json({ message: "Authentication required." });
  }

  const tokenPayload = verifySignedToken(token);
  if (!tokenPayload) {
    return res.status(401).json({ message: "Session expired or invalid." });
  }

  const admin = db.prepare("SELECT id, username, name FROM admins WHERE id = ?").get(tokenPayload.adminId);
  if (!admin) {
    return res.status(401).json({ message: "Session expired or invalid." });
  }

  req.admin = {
    id: admin.id,
    username: admin.username,
    name: admin.name,
    token
  };

  next();
};

const validateBookPayload = (payload, { allowPartial = false } = {}) => {
  const errors = [];
  const title = normalizeText(payload.title);
  const author = normalizeText(payload.author);
  const category = normalizeText(payload.category) || "General";
  const isbn = normalizeText(payload.isbn);
  const cover = normalizeText(payload.cover) || `https://picsum.photos/200/300?random=${Date.now()}`;

  if ((!allowPartial || Object.hasOwn(payload, "title")) && !title) {
    errors.push("Title is required.");
  }

  if ((!allowPartial || Object.hasOwn(payload, "author")) && !author) {
    errors.push("Author is required.");
  }

  if (Object.hasOwn(payload, "isbn") && isbn.length > 32) {
    errors.push("ISBN must be 32 characters or less.");
  }

  return {
    errors,
    data: {
      title,
      author,
      category,
      isbn,
      cover
    }
  };
};

const validateStudentPayload = (payload, { allowPartial = false } = {}) => {
  const errors = [];
  const name = normalizeText(payload.name);
  const course = normalizeText(payload.course);
  const email = normalizeText(payload.email).toLowerCase();

  if ((!allowPartial || Object.hasOwn(payload, "name")) && !name) {
    errors.push("Student name is required.");
  }

  if ((!allowPartial || Object.hasOwn(payload, "course")) && !course) {
    errors.push("Course is required.");
  }

  if (email && !/^\S+@\S+\.\S+$/.test(email)) {
    errors.push("A valid email is required.");
  }

  return {
    errors,
    data: {
      name,
      course,
      email
    }
  };
};

app.get("/api/health", (_req, res) => {
  res.json({ status: "ok" });
});

app.post("/api/auth/login", rateLimitAuth, (req, res) => {
  const username = normalizeText(req.body.username);
  const password = normalizeText(req.body.password);

  if (!username || !password) {
    registerFailedAuthAttempt(req);
    return res.status(400).json({ message: "Username and password are required." });
  }

  const admin = db.prepare("SELECT * FROM admins WHERE username = ?").get(username);
  if (!admin) {
    registerFailedAuthAttempt(req);
    return res.status(401).json({ message: "Invalid username or password." });
  }

  const verification = verifyPassword(password, admin);
  if (!verification.valid) {
    registerFailedAuthAttempt(req);
    return res.status(401).json({ message: "Invalid username or password." });
  }

  if (verification.needsUpgrade) {
    const upgradedPassword = createPasswordRecord(password);
    db.prepare(`
      UPDATE admins
      SET password_hash = ?, salt = ?, password_algo = ?, password_params = ?, password_updated_at = CURRENT_TIMESTAMP
      WHERE id = ?
    `).run(
      upgradedPassword.passwordHash,
      upgradedPassword.salt,
      upgradedPassword.passwordAlgo,
      upgradedPassword.passwordParams,
      admin.id
    );
  }

  const token = createToken(admin);

  clearFailedAuthAttempts(req);

  res.json({
    token,
    admin: {
      id: admin.id,
      username: admin.username,
      name: admin.name
    }
  });
});

app.get("/api/auth/me", authRequired, (req, res) => {
  res.json({ admin: req.admin });
});

app.post("/api/auth/logout", authRequired, (req, res) => {
  res.json({ message: "Logged out successfully." });
});

app.post("/api/auth/change-password", authRequired, (req, res) => {
  const currentPassword = normalizeText(req.body.currentPassword);
  const newPassword = normalizeText(req.body.newPassword);
  const confirmPassword = normalizeText(req.body.confirmPassword);

  if (!currentPassword || !newPassword || !confirmPassword) {
    return res.status(400).json({ message: "Current password, new password, and confirm password are required." });
  }

  if (newPassword.length < 8) {
    return res.status(400).json({ message: "New password must be at least 8 characters long." });
  }

  if (!/[A-Z]/.test(newPassword) || !/[a-z]/.test(newPassword) || !/\d/.test(newPassword)) {
    return res.status(400).json({ message: "New password must include uppercase, lowercase, and a number." });
  }

  if (newPassword !== confirmPassword) {
    return res.status(400).json({ message: "New password and confirm password must match." });
  }

  if (currentPassword === newPassword) {
    return res.status(400).json({ message: "New password must be different from the current password." });
  }

  const admin = db.prepare("SELECT * FROM admins WHERE id = ?").get(req.admin.id);
  const verification = verifyPassword(currentPassword, admin);

  if (!verification.valid) {
    return res.status(400).json({ message: "Current password is incorrect." });
  }

  const passwordRecord = createPasswordRecord(newPassword);
  db.prepare(`
    UPDATE admins
    SET password_hash = ?, salt = ?, password_algo = ?, password_params = ?, password_updated_at = CURRENT_TIMESTAMP
    WHERE id = ?
  `).run(
    passwordRecord.passwordHash,
    passwordRecord.salt,
    passwordRecord.passwordAlgo,
    passwordRecord.passwordParams,
    req.admin.id
  );

  res.json({ message: "Password changed successfully. Please login again." });
});

app.use("/api", authRequired);

app.get("/api/books", (req, res) => {
  const searchTerm = normalizeText(req.query.search);
  const status = normalizeText(req.query.status).toLowerCase();
  const category = normalizeText(req.query.category);

  let sql = `
    SELECT b.*, s.name AS issued_to_student_name
    FROM books b
    LEFT JOIN students s ON s.id = b.issued_to_student_id
    WHERE 1 = 1
  `;
  const params = [];

  if (searchTerm) {
    sql += " AND (b.title LIKE ? OR b.author LIKE ? OR b.isbn LIKE ? OR s.name LIKE ?)";
    const value = `%${searchTerm}%`;
    params.push(value, value, value, value);
  }

  if (status === "issued") {
    sql += " AND b.issued = 1";
  } else if (status === "available") {
    sql += " AND b.issued = 0";
  }

  if (category) {
    sql += " AND b.category = ?";
    params.push(category);
  }

  sql += " ORDER BY b.updated_at DESC, b.id DESC";

  const books = db.prepare(sql).all(...params).map(mapBook);
  res.json(books);
});

app.get("/api/books/:id", (req, res) => {
  const bookId = Number(req.params.id);
  const book = getBookById.get(bookId);

  if (!book) {
    return res.status(404).json({ message: "Book not found." });
  }

  res.json(mapBook(book));
});

app.post("/api/books", (req, res) => {
  const { errors, data } = validateBookPayload(req.body);
  if (errors.length > 0) {
    return res.status(400).json({ message: errors.join(" ") });
  }

  const result = db.prepare(`
    INSERT INTO books (title, author, category, isbn, cover, issued, issued_to_student_id, issued_at, updated_at)
    VALUES (?, ?, ?, ?, ?, 0, NULL, NULL, CURRENT_TIMESTAMP)
  `).run(data.title, data.author, data.category, data.isbn, data.cover);

  const book = getBookById.get(result.lastInsertRowid);
  res.status(201).json(mapBook(book));
});

app.put("/api/books/:id", (req, res) => {
  const bookId = Number(req.params.id);
  const existingBook = getBookById.get(bookId);

  if (!existingBook) {
    return res.status(404).json({ message: "Book not found." });
  }

  const { errors, data } = validateBookPayload(req.body);
  if (errors.length > 0) {
    return res.status(400).json({ message: errors.join(" ") });
  }

  db.prepare(`
    UPDATE books
    SET title = ?, author = ?, category = ?, isbn = ?, cover = ?, updated_at = CURRENT_TIMESTAMP
    WHERE id = ?
  `).run(data.title, data.author, data.category, data.isbn, data.cover, bookId);

  res.json(mapBook(getBookById.get(bookId)));
});

app.delete("/api/books/:id", (req, res) => {
  const bookId = Number(req.params.id);
  const existingBook = getBookById.get(bookId);

  if (!existingBook) {
    return res.status(404).json({ message: "Book not found." });
  }

  db.prepare("DELETE FROM books WHERE id = ?").run(bookId);
  res.json({ message: "Book deleted successfully." });
});

app.patch("/api/books/:id/toggle-issued", (req, res) => {
  const bookId = Number(req.params.id);
  const existingBook = getBookById.get(bookId);

  if (!existingBook) {
    return res.status(404).json({ message: "Book not found." });
  }

  if (!existingBook.issued) {
    const studentId = Number(req.body.studentId);
    if (!studentId || Number.isNaN(studentId)) {
      return res.status(400).json({ message: "Student selection is required to issue a book." });
    }

    const student = getStudentById.get(studentId);
    if (!student) {
      return res.status(404).json({ message: "Student not found." });
    }

    db.prepare(`
      UPDATE books
      SET issued = 1,
          issued_to_student_id = ?,
          issued_at = CURRENT_TIMESTAMP,
          updated_at = CURRENT_TIMESTAMP
      WHERE id = ?
    `).run(studentId, bookId);
  } else {
    db.prepare(`
      UPDATE books
      SET issued = 0,
          issued_to_student_id = NULL,
          issued_at = NULL,
          updated_at = CURRENT_TIMESTAMP
      WHERE id = ?
    `).run(bookId);
  }

  res.json(mapBook(getBookById.get(bookId)));
});

app.get("/api/students", (req, res) => {
  const searchTerm = normalizeText(req.query.search);

  let sql = `
    SELECT s.*, (
      SELECT COUNT(*)
      FROM books b
      WHERE b.issued_to_student_id = s.id AND b.issued = 1
    ) AS active_issued_count
    FROM students s
    WHERE 1 = 1
  `;
  const params = [];

  if (searchTerm) {
    sql += " AND (s.name LIKE ? OR s.course LIKE ? OR s.email LIKE ?)";
    const value = `%${searchTerm}%`;
    params.push(value, value, value);
  }

  sql += " ORDER BY s.updated_at DESC, s.id DESC";

  const students = db.prepare(sql).all(...params).map(mapStudent);
  res.json(students);
});

app.get("/api/students/:id", (req, res) => {
  const studentId = Number(req.params.id);
  const student = getStudentById.get(studentId);

  if (!student) {
    return res.status(404).json({ message: "Student not found." });
  }

  res.json(mapStudent(student));
});

app.post("/api/students", (req, res) => {
  const { errors, data } = validateStudentPayload(req.body);
  if (errors.length > 0) {
    return res.status(400).json({ message: errors.join(" ") });
  }

  const result = db.prepare(`
    INSERT INTO students (name, course, email, updated_at)
    VALUES (?, ?, ?, CURRENT_TIMESTAMP)
  `).run(data.name, data.course, data.email);

  res.status(201).json(mapStudent(getStudentById.get(result.lastInsertRowid)));
});

app.put("/api/students/:id", (req, res) => {
  const studentId = Number(req.params.id);
  const existingStudent = getStudentById.get(studentId);

  if (!existingStudent) {
    return res.status(404).json({ message: "Student not found." });
  }

  const { errors, data } = validateStudentPayload(req.body);
  if (errors.length > 0) {
    return res.status(400).json({ message: errors.join(" ") });
  }

  db.prepare(`
    UPDATE students
    SET name = ?, course = ?, email = ?, updated_at = CURRENT_TIMESTAMP
    WHERE id = ?
  `).run(data.name, data.course, data.email, studentId);

  res.json(mapStudent(getStudentById.get(studentId)));
});

app.delete("/api/students/:id", (req, res) => {
  const studentId = Number(req.params.id);
  const existingStudent = getStudentById.get(studentId);

  if (!existingStudent) {
    return res.status(404).json({ message: "Student not found." });
  }

  const activeIssuedBooks = db.prepare(
    "SELECT COUNT(*) AS count FROM books WHERE issued_to_student_id = ? AND issued = 1"
  ).get(studentId).count;

  if (activeIssuedBooks > 0) {
    return res.status(400).json({ message: "Return issued books before deleting this student." });
  }

  db.prepare("DELETE FROM students WHERE id = ?").run(studentId);
  res.json({ message: "Student deleted successfully." });
});

app.get("/api/dashboard", (_req, res) => {
  const bookStats = db.prepare(`
    SELECT
      COUNT(*) AS totalBooks,
      SUM(CASE WHEN issued = 1 THEN 1 ELSE 0 END) AS issuedBooks,
      SUM(CASE WHEN issued = 0 THEN 1 ELSE 0 END) AS availableBooks
    FROM books
  `).get();

  const studentStats = db.prepare("SELECT COUNT(*) AS totalStudents FROM students").get();
  const categoryStats = db.prepare(`
    SELECT category, COUNT(*) AS count
    FROM books
    GROUP BY category
    ORDER BY count DESC, category ASC
  `).all();

  res.json({
    totalBooks: Number(bookStats.totalBooks ?? 0),
    issuedBooks: Number(bookStats.issuedBooks ?? 0),
    availableBooks: Number(bookStats.availableBooks ?? 0),
    totalStudents: Number(studentStats.totalStudents ?? 0),
    categories: categoryStats.map((item) => ({
      category: item.category,
      count: Number(item.count)
    }))
  });
});

app.use(express.static(frontendDistPath));

app.get("/", (_req, res) => {
  res.sendFile(path.join(frontendDistPath, "index.html"));
});

app.get(/^(?!\/api).*/, (_req, res) => {
  res.sendFile(path.join(frontendDistPath, "index.html"));
});

app.use((err, _req, res, _next) => {
  console.error(err);
  res.status(500).json({ message: "Internal server error." });
});

let server;

if (!process.env.VERCEL) {
  server = app.listen(PORT, () => {
    console.log(`Library app running on http://localhost:${PORT}`);
  });
}

export { app, server };
export default app;
