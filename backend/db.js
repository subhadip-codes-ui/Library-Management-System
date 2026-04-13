import Database from "better-sqlite3";
import crypto from "node:crypto";
import fs from "node:fs";
import path from "node:path";
import { fileURLToPath } from "node:url";

const __filename = fileURLToPath(import.meta.url);
const __dirname = path.dirname(__filename);
const dataDir = process.env.VERCEL ? path.join("/tmp", "smart-library-data") : path.join(__dirname, "data");
const SCRYPT_KEY_LENGTH = 64;
const SCRYPT_COST = 16384;
const SCRYPT_BLOCK_SIZE = 8;
const SCRYPT_PARALLELIZATION = 1;

if (!fs.existsSync(dataDir)) {
  fs.mkdirSync(dataDir, { recursive: true });
}

const db = new Database(path.join(dataDir, "library.db"));

db.pragma("foreign_keys = ON");
db.pragma("journal_mode = MEMORY");
db.pragma("synchronous = OFF");

const tableExists = (tableName) => {
  const row = db
    .prepare("SELECT name FROM sqlite_master WHERE type = 'table' AND name = ?")
    .get(tableName);

  return Boolean(row);
};

const columnExists = (tableName, columnName) => {
  const columns = db.prepare(`PRAGMA table_info(${tableName})`).all();
  return columns.some((column) => column.name === columnName);
};

const ensureColumn = (tableName, columnName, definition) => {
  if (!columnExists(tableName, columnName)) {
    db.exec(`ALTER TABLE ${tableName} ADD COLUMN ${columnName} ${definition}`);
  }
};

const safeCompareHex = (left, right) => {
  const leftBuffer = Buffer.from(left || "", "hex");
  const rightBuffer = Buffer.from(right || "", "hex");

  if (leftBuffer.length !== rightBuffer.length || leftBuffer.length === 0) {
    return false;
  }

  return crypto.timingSafeEqual(leftBuffer, rightBuffer);
};

const hashPassword = (password, salt) =>
  crypto.createHash("sha256").update(`${password}:${salt}`).digest("hex");

const hashSessionToken = (token) => crypto.createHash("sha256").update(token).digest("hex");

const createScryptHash = (password, salt) =>
  crypto.scryptSync(password, salt, SCRYPT_KEY_LENGTH, {
    N: SCRYPT_COST,
    r: SCRYPT_BLOCK_SIZE,
    p: SCRYPT_PARALLELIZATION
  }).toString("hex");

const createPasswordRecord = (password) => {
  const salt = crypto.randomBytes(16).toString("hex");
  const passwordHash = createScryptHash(password, salt);

  return {
    salt,
    passwordHash,
    passwordAlgo: "scrypt",
    passwordParams: JSON.stringify({
      keyLength: SCRYPT_KEY_LENGTH,
      cost: SCRYPT_COST,
      blockSize: SCRYPT_BLOCK_SIZE,
      parallelization: SCRYPT_PARALLELIZATION
    })
  };
};

const verifyPassword = (password, admin) => {
  if (admin.password_algo === "scrypt") {
    const parsedParams = admin.password_params ? JSON.parse(admin.password_params) : {};
    const derivedKey = crypto.scryptSync(password, admin.salt, parsedParams.keyLength || SCRYPT_KEY_LENGTH, {
      N: parsedParams.cost || SCRYPT_COST,
      r: parsedParams.blockSize || SCRYPT_BLOCK_SIZE,
      p: parsedParams.parallelization || SCRYPT_PARALLELIZATION
    }).toString("hex");

    return {
      valid: safeCompareHex(derivedKey, admin.password_hash),
      needsUpgrade: false
    };
  }

  const legacyHash = hashPassword(password, admin.salt);

  return {
    valid: safeCompareHex(legacyHash, admin.password_hash),
    needsUpgrade: true
  };
};

if (!tableExists("books")) {
  db.exec(`
    CREATE TABLE books (
      id INTEGER PRIMARY KEY AUTOINCREMENT,
      title TEXT NOT NULL,
      author TEXT NOT NULL,
      category TEXT NOT NULL DEFAULT 'General',
      isbn TEXT NOT NULL DEFAULT '',
      cover TEXT NOT NULL,
      issued INTEGER NOT NULL DEFAULT 0,
      issued_to_student_id INTEGER,
      issued_at TEXT,
      created_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP,
      updated_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP,
      FOREIGN KEY (issued_to_student_id) REFERENCES students(id) ON DELETE SET NULL
    );
  `);
}

if (!tableExists("students")) {
  db.exec(`
    CREATE TABLE students (
      id INTEGER PRIMARY KEY AUTOINCREMENT,
      name TEXT NOT NULL,
      course TEXT NOT NULL,
      email TEXT NOT NULL DEFAULT '',
      created_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP,
      updated_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP
    );
  `);
}

ensureColumn("books", "category", "TEXT NOT NULL DEFAULT 'General'");
ensureColumn("books", "isbn", "TEXT NOT NULL DEFAULT ''");
ensureColumn("books", "issued_to_student_id", "INTEGER");
ensureColumn("books", "issued_at", "TEXT");
ensureColumn("books", "updated_at", "TEXT");
ensureColumn("students", "email", "TEXT NOT NULL DEFAULT ''");
ensureColumn("students", "updated_at", "TEXT");

if (!tableExists("admins")) {
  db.exec(`
    CREATE TABLE admins (
      id INTEGER PRIMARY KEY AUTOINCREMENT,
      username TEXT NOT NULL UNIQUE,
      password_hash TEXT NOT NULL,
      salt TEXT NOT NULL,
      password_algo TEXT NOT NULL DEFAULT 'scrypt',
      password_params TEXT NOT NULL DEFAULT '',
      name TEXT NOT NULL,
      password_updated_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP,
      created_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP
    );
  `);
}

ensureColumn("admins", "password_algo", "TEXT NOT NULL DEFAULT 'sha256'");
ensureColumn("admins", "password_params", "TEXT NOT NULL DEFAULT ''");
ensureColumn("admins", "password_updated_at", "TEXT");

if (!tableExists("sessions")) {
  db.exec(`
    CREATE TABLE sessions (
      id INTEGER PRIMARY KEY AUTOINCREMENT,
      token TEXT NOT NULL DEFAULT '',
      token_hash TEXT NOT NULL UNIQUE,
      admin_id INTEGER NOT NULL,
      ip_address TEXT NOT NULL DEFAULT '',
      user_agent TEXT NOT NULL DEFAULT '',
      last_seen_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP,
      expires_at TEXT NOT NULL,
      created_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP,
      FOREIGN KEY (admin_id) REFERENCES admins(id) ON DELETE CASCADE
    );
  `);
}

ensureColumn("sessions", "token", "TEXT NOT NULL DEFAULT ''");
ensureColumn("sessions", "token_hash", "TEXT");
ensureColumn("sessions", "ip_address", "TEXT NOT NULL DEFAULT ''");
ensureColumn("sessions", "user_agent", "TEXT NOT NULL DEFAULT ''");
ensureColumn("sessions", "last_seen_at", "TEXT");

db.prepare("UPDATE books SET updated_at = COALESCE(updated_at, created_at, CURRENT_TIMESTAMP)").run();
db.prepare("UPDATE students SET updated_at = COALESCE(updated_at, created_at, CURRENT_TIMESTAMP)").run();
db.prepare("UPDATE admins SET password_updated_at = COALESCE(password_updated_at, created_at, CURRENT_TIMESTAMP)").run();
db.prepare("UPDATE sessions SET last_seen_at = COALESCE(last_seen_at, created_at, CURRENT_TIMESTAMP)").run();

const adminCount = db.prepare("SELECT COUNT(*) AS count FROM admins").get().count;
if (adminCount === 0) {
  const defaultUsername = process.env.ADMIN_USERNAME || "admin";
  const defaultPassword = process.env.ADMIN_PASSWORD || "admin123";
  const defaultName = process.env.ADMIN_NAME || "Library Admin";
  const passwordRecord = createPasswordRecord(defaultPassword);

  db.prepare(`
    INSERT INTO admins (username, password_hash, salt, password_algo, password_params, name, password_updated_at)
    VALUES (?, ?, ?, ?, ?, ?, CURRENT_TIMESTAMP)
  `).run(
    defaultUsername,
    passwordRecord.passwordHash,
    passwordRecord.salt,
    passwordRecord.passwordAlgo,
    passwordRecord.passwordParams,
    defaultName
  );
}

const bookCount = db.prepare("SELECT COUNT(*) AS count FROM books").get().count;
if (bookCount === 0) {
  const insertBook = db.prepare(
    `INSERT INTO books (title, author, category, isbn, cover, issued, issued_to_student_id, issued_at)
     VALUES (?, ?, ?, ?, ?, ?, ?, ?)`
  );

  const seedBooks = [
    ["Clean Code", "Robert C Martin", "Programming", "9780132350884", "https://picsum.photos/200/300?1", 0, null, null],
    ["Atomic Habits", "James Clear", "Self Help", "9781847941831", "https://picsum.photos/200/300?2", 0, null, null],
    ["Deep Work", "Cal Newport", "Productivity", "9781455586691", "https://picsum.photos/200/300?3", 0, null, null],
    ["Pragmatic Programmer", "Andrew Hunt", "Programming", "9780135957059", "https://picsum.photos/200/300?4", 0, null, null]
  ];

  const insertManyBooks = db.transaction((books) => {
    for (const book of books) {
      insertBook.run(...book);
    }
  });

  insertManyBooks(seedBooks);
}

const studentCount = db.prepare("SELECT COUNT(*) AS count FROM students").get().count;
if (studentCount === 0) {
  const insertStudent = db.prepare(
    "INSERT INTO students (name, course, email) VALUES (?, ?, ?)"
  );

  const seedStudents = [
    ["Rahul Sharma", "BCA", "rahul.sharma@example.com"],
    ["Priya Patel", "B.Tech", "priya.patel@example.com"],
    ["Arjun Mehta", "BSc IT", "arjun.mehta@example.com"],
    ["Neha Shah", "MCA", "neha.shah@example.com"]
  ];

  const insertManyStudents = db.transaction((students) => {
    for (const student of students) {
      insertStudent.run(...student);
    }
  });

  insertManyStudents(seedStudents);
}

const staleBooks = db.prepare(`
  SELECT id
  FROM books
  WHERE issued = 1
    AND issued_to_student_id IS NOT NULL
    AND issued_to_student_id NOT IN (SELECT id FROM students)
`).all();

if (staleBooks.length > 0) {
  const resetBook = db.prepare(
    "UPDATE books SET issued = 0, issued_to_student_id = NULL, issued_at = NULL, updated_at = CURRENT_TIMESTAMP WHERE id = ?"
  );

  const cleanup = db.transaction((books) => {
    for (const book of books) {
      resetBook.run(book.id);
    }
  });

  cleanup(staleBooks);
}

const cleanupSessions = () => {
  db.prepare("DELETE FROM sessions WHERE expires_at <= CURRENT_TIMESTAMP OR token_hash IS NULL OR token_hash = ''").run();
};

cleanupSessions();

export {
  cleanupSessions,
  createPasswordRecord,
  db,
  hashPassword,
  hashSessionToken,
  verifyPassword
};
export default db;
