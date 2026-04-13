import { useEffect, useMemo, useState } from "react";
import type { FormEvent } from "react";
import {
  BookOpen,
  GraduationCap,
  Library,
  LogOut,
  Moon,
  Pencil,
  Search,
  Sun,
  Trash2,
  UserCheck,
  Users
} from "lucide-react";
import "./App.css";

interface Admin {
  id: number;
  username: string;
  name: string;
}

interface Book {
  id: number;
  title: string;
  author: string;
  category: string;
  isbn: string;
  cover: string;
  issued: boolean;
  issuedAt: string | null;
  issuedToStudentId: number | null;
  issuedToStudentName: string | null;
}

interface Student {
  id: number;
  name: string;
  course: string;
  email: string;
  activeIssuedCount: number;
}

interface DashboardStats {
  totalBooks: number;
  issuedBooks: number;
  availableBooks: number;
  totalStudents: number;
  categories: Array<{
    category: string;
    count: number;
  }>;
}

interface BookFormState {
  title: string;
  author: string;
  category: string;
  isbn: string;
  cover: string;
}

interface StudentFormState {
  name: string;
  course: string;
  email: string;
}

interface PasswordFormState {
  currentPassword: string;
  newPassword: string;
  confirmPassword: string;
}

const defaultBookForm: BookFormState = {
  title: "",
  author: "",
  category: "General",
  isbn: "",
  cover: ""
};

const defaultStudentForm: StudentFormState = {
  name: "",
  course: "",
  email: ""
};

const defaultPasswordForm: PasswordFormState = {
  currentPassword: "",
  newPassword: "",
  confirmPassword: ""
};

const bookPlaceholderCover =
  "data:image/svg+xml;utf8," +
  encodeURIComponent(`
    <svg xmlns="http://www.w3.org/2000/svg" width="320" height="420" viewBox="0 0 320 420">
      <defs>
        <linearGradient id="bg" x1="0" x2="1" y1="0" y2="1">
          <stop offset="0%" stop-color="#30443b"/>
          <stop offset="100%" stop-color="#b17241"/>
        </linearGradient>
      </defs>
      <rect width="320" height="420" rx="28" fill="url(#bg)"/>
      <rect x="34" y="34" width="252" height="352" rx="18" fill="rgba(255,248,240,0.88)"/>
      <path d="M104 123h112M104 165h112M104 207h72" stroke="#6d4f3a" stroke-width="14" stroke-linecap="round"/>
      <rect x="104" y="255" width="112" height="72" rx="14" fill="#d8c3ad"/>
      <path d="M132 291h56" stroke="#8b4e2f" stroke-width="10" stroke-linecap="round"/>
      <text x="160" y="362" text-anchor="middle" font-family="Georgia, serif" font-size="26" fill="#3a2c22">Book Cover</text>
    </svg>
  `);

const tokenStorageKey = "library_admin_token";

export default function App() {
  const [token, setToken] = useState(localStorage.getItem(tokenStorageKey) || "");
  const [admin, setAdmin] = useState<Admin | null>(null);
  const [authLoading, setAuthLoading] = useState(Boolean(localStorage.getItem(tokenStorageKey)));
  const [dark, setDark] = useState(false);
  const [page, setPage] = useState<"dashboard" | "books" | "students">("dashboard");
  const [loginForm, setLoginForm] = useState({ username: "admin", password: "admin123" });
  const [bookForm, setBookForm] = useState<BookFormState>(defaultBookForm);
  const [studentForm, setStudentForm] = useState<StudentFormState>(defaultStudentForm);
  const [passwordForm, setPasswordForm] = useState<PasswordFormState>(defaultPasswordForm);
  const [editingBookId, setEditingBookId] = useState<number | null>(null);
  const [editingStudentId, setEditingStudentId] = useState<number | null>(null);
  const [books, setBooks] = useState<Book[]>([]);
  const [students, setStudents] = useState<Student[]>([]);
  const [stats, setStats] = useState<DashboardStats>({
    totalBooks: 0,
    issuedBooks: 0,
    availableBooks: 0,
    totalStudents: 0,
    categories: []
  });
  const [bookSearch, setBookSearch] = useState("");
  const [studentSearch, setStudentSearch] = useState("");
  const [bookStatusFilter, setBookStatusFilter] = useState("all");
  const [selectedStudentByBook, setSelectedStudentByBook] = useState<Record<number, string>>({});
  const [loading, setLoading] = useState(false);
  const [authSubmitting, setAuthSubmitting] = useState(false);
  const [savingBook, setSavingBook] = useState(false);
  const [savingStudent, setSavingStudent] = useState(false);
  const [savingPassword, setSavingPassword] = useState(false);
  const [error, setError] = useState("");
  const [success, setSuccess] = useState("");

  const apiFetch = async (url: string, options: RequestInit = {}, requiresAuth = true) => {
    const headers = new Headers(options.headers || {});

    if (requiresAuth && token) {
      headers.set("Authorization", `Bearer ${token}`);
    }

    if (options.body && !headers.has("Content-Type")) {
      headers.set("Content-Type", "application/json");
    }

    const response = await fetch(url, { ...options, headers });

    if (response.status === 401 && requiresAuth) {
      handleLogout(false);
      throw new Error("Session expired. Please login again.");
    }

    const contentType = response.headers.get("content-type") || "";
    const payload = contentType.includes("application/json") ? await response.json() : null;

    if (!response.ok) {
      throw new Error(payload?.message || "Request failed.");
    }

    return payload;
  };

  const loadProtectedData = async () => {
    setLoading(true);
    setError("");

    try {
      const bookQuery = new URLSearchParams();
      if (bookSearch.trim()) {
        bookQuery.set("search", bookSearch.trim());
      }
      if (bookStatusFilter !== "all") {
        bookQuery.set("status", bookStatusFilter);
      }

      const studentQuery = new URLSearchParams();
      if (studentSearch.trim()) {
        studentQuery.set("search", studentSearch.trim());
      }

      const [booksData, studentsData, dashboardData] = await Promise.all([
        apiFetch(`/api/books${bookQuery.toString() ? `?${bookQuery.toString()}` : ""}`),
        apiFetch(`/api/students${studentQuery.toString() ? `?${studentQuery.toString()}` : ""}`),
        apiFetch("/api/dashboard")
      ]);

      setBooks(booksData);
      setStudents(studentsData);
      setStats(dashboardData);
    } catch (requestError) {
      setError(requestError instanceof Error ? requestError.message : "Something went wrong.");
    } finally {
      setLoading(false);
    }
  };

  const loadSession = async () => {
    if (!token) {
      setAuthLoading(false);
      return;
    }

    try {
      const data = await apiFetch("/api/auth/me");
      setAdmin(data.admin);
    } catch (requestError) {
      setError(requestError instanceof Error ? requestError.message : "Something went wrong.");
    } finally {
      setAuthLoading(false);
    }
  };

  useEffect(() => {
    loadSession();
  }, [token]);

  useEffect(() => {
    if (admin) {
      loadProtectedData();
    }
  }, [admin, bookSearch, studentSearch, bookStatusFilter]);

  const categorySummary = useMemo(() => {
    return stats.categories.length > 0 ? stats.categories : [];
  }, [stats.categories]);

  const resolveBookCover = (cover: string) => {
    const trimmedCover = cover.trim();
    return trimmedCover ? trimmedCover : bookPlaceholderCover;
  };

  const resetBookForm = () => {
    setBookForm(defaultBookForm);
    setEditingBookId(null);
  };

  const resetStudentForm = () => {
    setStudentForm(defaultStudentForm);
    setEditingStudentId(null);
  };

  const resetPasswordForm = () => {
    setPasswordForm(defaultPasswordForm);
  };

  const handleLogout = async (callApi = true) => {
    try {
      if (callApi && token) {
        await apiFetch("/api/auth/logout", { method: "POST" });
      }
    } catch {
      // Ignore logout API errors and clear local state anyway.
    }

    localStorage.removeItem(tokenStorageKey);
    setToken("");
    setAdmin(null);
    setBooks([]);
    setStudents([]);
    setSuccess("");
    setError("");
    resetBookForm();
    resetStudentForm();
  };

  const handleLogin = async (event: FormEvent<HTMLFormElement>) => {
    event.preventDefault();
    setAuthSubmitting(true);
    setError("");
    setSuccess("");

    try {
      const data = await apiFetch(
        "/api/auth/login",
        {
          method: "POST",
          body: JSON.stringify(loginForm)
        },
        false
      );

      localStorage.setItem(tokenStorageKey, data.token);
      setToken(data.token);
      setAdmin(data.admin);
      setSuccess("Login successful.");
    } catch (requestError) {
      setError(requestError instanceof Error ? requestError.message : "Unable to login.");
    } finally {
      setAuthSubmitting(false);
    }
  };

  const submitBook = async (event: FormEvent<HTMLFormElement>) => {
    event.preventDefault();
    setSavingBook(true);
    setError("");
    setSuccess("");

    try {
      await apiFetch(editingBookId ? `/api/books/${editingBookId}` : "/api/books", {
        method: editingBookId ? "PUT" : "POST",
        body: JSON.stringify(bookForm)
      });

      setSuccess(editingBookId ? "Book updated successfully." : "Book created successfully.");
      resetBookForm();
      await loadProtectedData();
    } catch (requestError) {
      setError(requestError instanceof Error ? requestError.message : "Unable to save book.");
    } finally {
      setSavingBook(false);
    }
  };

  const submitStudent = async (event: FormEvent<HTMLFormElement>) => {
    event.preventDefault();
    setSavingStudent(true);
    setError("");
    setSuccess("");

    try {
      await apiFetch(editingStudentId ? `/api/students/${editingStudentId}` : "/api/students", {
        method: editingStudentId ? "PUT" : "POST",
        body: JSON.stringify(studentForm)
      });

      setSuccess(editingStudentId ? "Student updated successfully." : "Student created successfully.");
      resetStudentForm();
      await loadProtectedData();
    } catch (requestError) {
      setError(requestError instanceof Error ? requestError.message : "Unable to save student.");
    } finally {
      setSavingStudent(false);
    }
  };

  const submitPasswordChange = async (event: FormEvent<HTMLFormElement>) => {
    event.preventDefault();
    setSavingPassword(true);
    setError("");
    setSuccess("");

    try {
      const data = await apiFetch("/api/auth/change-password", {
        method: "POST",
        body: JSON.stringify(passwordForm)
      });

      resetPasswordForm();
      setSuccess(data.message || "Password changed successfully.");
      await handleLogout(false);
    } catch (requestError) {
      setError(requestError instanceof Error ? requestError.message : "Unable to change password.");
    } finally {
      setSavingPassword(false);
    }
  };

  const handleBookEdit = (book: Book) => {
    setPage("books");
    setEditingBookId(book.id);
    setBookForm({
      title: book.title,
      author: book.author,
      category: book.category,
      isbn: book.isbn,
      cover: book.cover
    });
  };

  const handleStudentEdit = (student: Student) => {
    setPage("students");
    setEditingStudentId(student.id);
    setStudentForm({
      name: student.name,
      course: student.course,
      email: student.email
    });
  };

  const handleBookDelete = async (bookId: number) => {
    const confirmed = window.confirm("Delete this book?");
    if (!confirmed) {
      return;
    }

    setError("");
    setSuccess("");

    try {
      await apiFetch(`/api/books/${bookId}`, { method: "DELETE" });
      setSuccess("Book deleted successfully.");
      if (editingBookId === bookId) {
        resetBookForm();
      }
      await loadProtectedData();
    } catch (requestError) {
      setError(requestError instanceof Error ? requestError.message : "Unable to delete book.");
    }
  };

  const handleStudentDelete = async (studentId: number) => {
    const confirmed = window.confirm("Delete this student?");
    if (!confirmed) {
      return;
    }

    setError("");
    setSuccess("");

    try {
      await apiFetch(`/api/students/${studentId}`, { method: "DELETE" });
      setSuccess("Student deleted successfully.");
      if (editingStudentId === studentId) {
        resetStudentForm();
      }
      await loadProtectedData();
    } catch (requestError) {
      setError(requestError instanceof Error ? requestError.message : "Unable to delete student.");
    }
  };

  const handleIssueToggle = async (book: Book) => {
    setError("");
    setSuccess("");

    try {
      const body = book.issued
        ? undefined
        : JSON.stringify({ studentId: Number(selectedStudentByBook[book.id]) });

      await apiFetch(`/api/books/${book.id}/toggle-issued`, {
        method: "PATCH",
        body
      });

      setSuccess(book.issued ? "Book returned successfully." : "Book issued successfully.");
      await loadProtectedData();
    } catch (requestError) {
      setError(requestError instanceof Error ? requestError.message : "Unable to update issue status.");
    }
  };

  if (authLoading) {
    return <div className="login-page"><div className="login-box"><h1>Checking Session...</h1></div></div>;
  }

  if (!admin) {
    return (
      <div className="login-page">
        <form className="login-box" onSubmit={handleLogin}>
          <h1>Smart Library</h1>
          <p>Admin Dashboard Login</p>
          <p className="hint">Default login: `admin` / `admin123`</p>

          <input
            placeholder="Username"
            value={loginForm.username}
            onChange={(event) => setLoginForm((current) => ({ ...current, username: event.target.value }))}
          />
          <input
            placeholder="Password"
            type="password"
            value={loginForm.password}
            onChange={(event) => setLoginForm((current) => ({ ...current, password: event.target.value }))}
          />

          {error && <div className="message error-message full-width">{error}</div>}

          <button type="submit" disabled={authSubmitting}>
            {authSubmitting ? "Signing in..." : "Login"}
          </button>
        </form>
      </div>
    );
  }

  return (
    <div className={dark ? "app dark" : "app"}>
      <aside className="sidebar">
        <div>
          <h2 className="logo">Smart Library</h2>
          <p className="sidebar-subtitle">Signed in as {admin.name}</p>

          <nav>
            <p onClick={() => setPage("dashboard")}>Dashboard</p>
            <p onClick={() => setPage("books")}>Books</p>
            <p onClick={() => setPage("students")}>Students</p>
          </nav>
        </div>

        <div className="bottom stacked">
          <button className="theme-btn wide-btn" onClick={() => setDark(!dark)}>
            {dark ? <Sun size={18} /> : <Moon size={18} />} {dark ? "Light" : "Dark"}
          </button>

          <button className="logout wide-btn" onClick={() => handleLogout()}>
            <LogOut size={18} /> Logout
          </button>
        </div>
      </aside>

      <main className="main">
        {(error || success) && (
          <div className="alerts">
            {error && <div className="message error-message">{error}</div>}
            {success && <div className="message success-message">{success}</div>}
          </div>
        )}

        {loading && <div className="message">Loading library data...</div>}

        {!loading && page === "dashboard" && (
          <>
            <h1 className="title">Dashboard Analytics</h1>

            <div className="stats">
              <div className="card">
                <Library size={30} />
                <h2>{stats.totalBooks}</h2>
                <p>Total Books</p>
              </div>

              <div className="card">
                <BookOpen size={30} />
                <h2>{stats.availableBooks}</h2>
                <p>Available Books</p>
              </div>

              <div className="card">
                <UserCheck size={30} />
                <h2>{stats.issuedBooks}</h2>
                <p>Issued Books</p>
              </div>

              <div className="card">
                <GraduationCap size={30} />
                <h2>{stats.totalStudents}</h2>
                <p>Total Students</p>
              </div>
            </div>

            <section className="panel">
              <div className="panel-header">
                <h2>Category Breakdown</h2>
              </div>

              <div className="category-list">
                {categorySummary.map((item) => (
                  <div className="category-item" key={item.category}>
                    <div>
                      <strong>{item.category}</strong>
                      <p>{item.count} books</p>
                    </div>
                    <div className="category-bar-track">
                      <div
                        className="category-bar-fill"
                        style={{ width: `${stats.totalBooks ? (item.count / stats.totalBooks) * 100 : 0}%` }}
                      />
                    </div>
                  </div>
                ))}
              </div>
            </section>

            <section className="panel">
              <div className="panel-header">
                <h2>Security Settings</h2>
              </div>

              <form className="editor-form" onSubmit={submitPasswordChange}>
                <input
                  type="password"
                  placeholder="Current Password"
                  value={passwordForm.currentPassword}
                  onChange={(event) =>
                    setPasswordForm((current) => ({ ...current, currentPassword: event.target.value }))
                  }
                />
                <input
                  type="password"
                  placeholder="New Password"
                  value={passwordForm.newPassword}
                  onChange={(event) =>
                    setPasswordForm((current) => ({ ...current, newPassword: event.target.value }))
                  }
                />
                <input
                  type="password"
                  placeholder="Confirm New Password"
                  value={passwordForm.confirmPassword}
                  onChange={(event) =>
                    setPasswordForm((current) => ({ ...current, confirmPassword: event.target.value }))
                  }
                />

                <div className="form-actions">
                  <button type="submit" disabled={savingPassword}>
                    {savingPassword ? "Updating..." : "Change Password"}
                  </button>
                </div>
              </form>
            </section>
          </>
        )}

        {!loading && page === "books" && (
          <div className="page-grid">
            <section className="panel form-panel">
              <div className="panel-header">
                <h2>{editingBookId ? "Edit Book" : "Add Book"}</h2>
              </div>

              <form className="editor-form" onSubmit={submitBook}>
                <input
                  placeholder="Book Title"
                  value={bookForm.title}
                  onChange={(event) => setBookForm((current) => ({ ...current, title: event.target.value }))}
                />
                <input
                  placeholder="Author"
                  value={bookForm.author}
                  onChange={(event) => setBookForm((current) => ({ ...current, author: event.target.value }))}
                />
                <input
                  placeholder="Category"
                  value={bookForm.category}
                  onChange={(event) => setBookForm((current) => ({ ...current, category: event.target.value }))}
                />
                <input
                  placeholder="ISBN"
                  value={bookForm.isbn}
                  onChange={(event) => setBookForm((current) => ({ ...current, isbn: event.target.value }))}
                />
                <input
                  placeholder="Cover Image URL (optional)"
                  value={bookForm.cover}
                  onChange={(event) => setBookForm((current) => ({ ...current, cover: event.target.value }))}
                />

                <div className="form-actions">
                  <button type="submit" disabled={savingBook}>
                    {savingBook ? "Saving..." : editingBookId ? "Update Book" : "Create Book"}
                  </button>
                  {editingBookId && (
                    <button type="button" className="secondary-btn" onClick={resetBookForm}>
                      Cancel
                    </button>
                  )}
                </div>
              </form>
            </section>

            <section className="panel content-panel">
              <div className="panel-header responsive-row">
                <h2>Book Inventory</h2>
                <div className="toolbar">
                  <div className="search compact-search">
                    <Search size={18} />
                    <input
                      placeholder="Search books"
                      value={bookSearch}
                      onChange={(event) => setBookSearch(event.target.value)}
                    />
                  </div>
                  <select value={bookStatusFilter} onChange={(event) => setBookStatusFilter(event.target.value)}>
                    <option value="all">All</option>
                    <option value="available">Available</option>
                    <option value="issued">Issued</option>
                  </select>
                </div>
              </div>

              <div className="book-grid enhanced-grid">
                {books.map((book) => (
                  <div className="book-card" key={book.id}>
                    <img
                      src={resolveBookCover(book.cover)}
                      alt={book.title}
                      onError={(event) => {
                        event.currentTarget.onerror = null;
                        event.currentTarget.src = bookPlaceholderCover;
                      }}
                    />
                    <h3>{book.title}</h3>
                    <p>{book.author}</p>
                    <small>{book.category} {book.isbn ? `| ${book.isbn}` : ""}</small>

                    <span className={book.issued ? "issued" : "available"}>
                      {book.issued ? `Issued to ${book.issuedToStudentName || "Student"}` : "Available"}
                    </span>

                    {!book.issued && (
                      <select
                        value={selectedStudentByBook[book.id] || ""}
                        onChange={(event) =>
                          setSelectedStudentByBook((current) => ({ ...current, [book.id]: event.target.value }))
                        }
                      >
                        <option value="">Select student to issue</option>
                        {students.map((student) => (
                          <option key={student.id} value={student.id}>
                            {student.name}
                          </option>
                        ))}
                      </select>
                    )}

                    <div className="card-actions">
                      <button className="toggle" onClick={() => handleIssueToggle(book)}>
                        {book.issued ? "Return" : "Issue"}
                      </button>
                      <button className="icon-btn" onClick={() => handleBookEdit(book)}>
                        <Pencil size={16} />
                      </button>
                      <button className="icon-btn danger-btn" onClick={() => handleBookDelete(book.id)}>
                        <Trash2 size={16} />
                      </button>
                    </div>
                  </div>
                ))}

                {!books.length && <div className="message">No books found.</div>}
              </div>
            </section>
          </div>
        )}

        {!loading && page === "students" && (
          <div className="page-grid">
            <section className="panel form-panel">
              <div className="panel-header">
                <h2>{editingStudentId ? "Edit Student" : "Add Student"}</h2>
              </div>

              <form className="editor-form" onSubmit={submitStudent}>
                <input
                  placeholder="Student Name"
                  value={studentForm.name}
                  onChange={(event) => setStudentForm((current) => ({ ...current, name: event.target.value }))}
                />
                <input
                  placeholder="Course"
                  value={studentForm.course}
                  onChange={(event) => setStudentForm((current) => ({ ...current, course: event.target.value }))}
                />
                <input
                  placeholder="Email"
                  value={studentForm.email}
                  onChange={(event) => setStudentForm((current) => ({ ...current, email: event.target.value }))}
                />

                <div className="form-actions">
                  <button type="submit" disabled={savingStudent}>
                    {savingStudent ? "Saving..." : editingStudentId ? "Update Student" : "Create Student"}
                  </button>
                  {editingStudentId && (
                    <button type="button" className="secondary-btn" onClick={resetStudentForm}>
                      Cancel
                    </button>
                  )}
                </div>
              </form>
            </section>

            <section className="panel content-panel">
              <div className="panel-header responsive-row">
                <h2>Students</h2>
                <div className="search compact-search">
                  <Search size={18} />
                  <input
                    placeholder="Search students"
                    value={studentSearch}
                    onChange={(event) => setStudentSearch(event.target.value)}
                  />
                </div>
              </div>

              <div className="student-grid enhanced-grid">
                {students.map((student) => (
                  <div className="student-card" key={student.id}>
                    <Users size={28} />
                    <h3>{student.name}</h3>
                    <p>{student.course}</p>
                    <small>{student.email || "No email"}</small>
                    <span className="issued neutral-badge">Issued Books: {student.activeIssuedCount}</span>
                    <div className="card-actions">
                      <button className="icon-btn" onClick={() => handleStudentEdit(student)}>
                        <Pencil size={16} />
                      </button>
                      <button className="icon-btn danger-btn" onClick={() => handleStudentDelete(student.id)}>
                        <Trash2 size={16} />
                      </button>
                    </div>
                  </div>
                ))}

                {!students.length && <div className="message">No students found.</div>}
              </div>
            </section>
          </div>
        )}
      </main>
    </div>
  );
}
