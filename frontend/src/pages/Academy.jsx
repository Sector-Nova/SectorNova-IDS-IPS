import { useEffect, useMemo, useState } from "react";
import { Link, useLocation, useNavigate } from "react-router-dom";
import client from "../api/client";
import { ACADEMY_NAME } from "../config/brand";
import "./academy.css";
import "./academy-overrides.css";

const quizQuestion = {
  prompt: "Which choice best supports reliable, secure learning?",
  options: ["Verify the source and understand the fundamentals", "Reuse unknown commands without checking", "Share passwords with classmates"],
  answer: 0,
};

function CourseCard({ course }) {
  return <Link className="academy-course" to={`/courses/${course.slug}`}>
    <span className="academy-course-icon">{course.title.slice(0, 1)}</span>
    <span className="academy-course-meta">{course.lessons.length} lessons</span>
    <h3>{course.title}</h3>
    <p>Build practical foundations with clear, step-by-step lessons.</p>
    <span className="academy-course-link">Explore course <b>→</b></span>
  </Link>;
}

export default function Academy() {
  const location = useLocation();
  const navigate = useNavigate();
  const [courses, setCourses] = useState([]);
  const [user, setUser] = useState(null);
  const [progress, setProgress] = useState([]);
  const [notice, setNotice] = useState("");
  const [error, setError] = useState("");
  const [score, setScore] = useState(null);
  const [answer, setAnswer] = useState("");
  const [publicTunnelOn, setPublicTunnelOn] = useState(false);

  useEffect(() => {
    client.get("/api/public-access/status")
      .then(({ data }) => setPublicTunnelOn(Boolean(data.enabled)))
      .catch(() => setPublicTunnelOn(false));
    const tunnelTimer = window.setInterval(() => {
      client.get("/api/public-access/status")
        .then(({ data }) => setPublicTunnelOn(Boolean(data.enabled)))
        .catch(() => setPublicTunnelOn(false));
    }, 10000);
    client.get("/api/site/courses")
      .then(({ data }) => setCourses(data))
      .catch(() => setError("Courses are temporarily unavailable."));
    if (localStorage.getItem("site_access_token")) {
      client.get("/api/site/auth/me")
        .then(({ data }) => setUser(data))
        .catch(() => {
          localStorage.removeItem("site_access_token");
          setUser(null);
        });
    }
    return () => window.clearInterval(tunnelTimer);
  }, []);

  const courseSlug = location.pathname.match(/^\/courses\/([^/]+)/)?.[1];
  const course = useMemo(
    () => courses.find((item) => item.slug === courseSlug),
    [courses, courseSlug],
  );

  useEffect(() => {
    if (location.pathname === "/progress" && user) {
      client.get("/api/site/progress")
        .then(({ data }) => setProgress(data))
        .catch(() => setError("Could not load your saved progress."));
    }
  }, [location.pathname, user]);

  function showError(reason) {
    setError(reason.response?.data?.detail || "Unable to complete that request. Please try again.");
  }

  async function submitAuth(event, action) {
    event.preventDefault();
    setError("");
    const form = new FormData(event.currentTarget);
    try {
      if (action === "register") {
        await client.post("/api/site/auth/register", {
          username: form.get("username"),
          password: form.get("password"),
        });
        setNotice("Your account is ready. Sign in to start learning.");
        navigate("/login");
        return;
      }
      const { data } = await client.post("/api/site/auth/login", {
        username: form.get("username"),
        password: form.get("password"),
      });
      localStorage.setItem("site_access_token", data.access_token);
      const profile = await client.get("/api/site/auth/me");
      setUser(profile.data);
      navigate("/courses");
    } catch (reason) {
      showError(reason);
    }
  }

  async function submitQuiz(event, courseItem, lesson) {
    event.preventDefault();
    const correct = Number(answer) === quizQuestion.answer;
    setScore(correct ? 100 : 0);
    if (!correct || !user) return;
    try {
      await client.post(`/api/site/progress/${courseItem.slug}/${encodeURIComponent(lesson)}`);
      setProgress((items) => items.some((item) => item.course_slug === courseItem.slug && item.lesson_slug === lesson)
        ? items
        : [...items, { course_slug: courseItem.slug, lesson_slug: lesson }]);
    } catch (reason) {
      showError(reason);
    }
  }

  async function logout() {
    try {
      await client.post("/api/site/auth/logout");
    } catch {
      setError("Your server session could not be cleared. This browser session was signed out.");
    } finally {
      localStorage.removeItem("site_access_token");
      setUser(null);
      navigate("/");
    }
  }

  const activeCourse = course || courses[0];
  const completedForCourse = activeCourse
    ? progress.filter((item) => item.course_slug === activeCourse.slug).length
    : 0;

  return <div className="academy">
    <header className="academy-header">
      <Link to="/" className="academy-brand"><span className="academy-brand-icon">S</span>{ACADEMY_NAME}</Link>
      <nav aria-label="Main navigation">
        <Link to="/">Home</Link><Link to="/courses">Courses</Link>
        {user ? <><Link to="/progress">My Progress</Link><Link to="/profile">Profile</Link><button onClick={logout}>Log out</button></> :
          <><Link to="/login">Log in</Link><Link className="academy-nav-cta" to="/register">Get started</Link></>}
      </nav>
    </header>
    <main>
      {publicTunnelOn && <div className="academy-public-warning" role="status"><b>Public tunnel is ON.</b> Anyone with the URL can reach the Academy.</div>}
      {notice && <p className="academy-notice">{notice}</p>}
      {error && <p className="academy-error" role="alert">{error}</p>}

      {location.pathname === "/" && <section className="academy-hero">
        <div><span className="academy-eyebrow">LEARN AT YOUR OWN PACE</span><h1>Build skills for a more confident digital world.</h1>
          <p>Practical, approachable courses in networking, Linux, web fundamentals, and Python.</p>
          <Link className="academy-button" to="/courses">Browse courses <span>→</span></Link>
        </div><div className="academy-hero-card"><span>YOUR LEARNING PATH</span><b>Start with the basics</b><div className="academy-progress-track"><i style={{ width: "38%" }} /></div><small>Explore a lesson today</small></div>
      </section>}

      {(location.pathname === "/courses" || location.pathname === "/") && <section className="academy-section">
        <div className="academy-section-heading"><div><span className="academy-eyebrow">COURSE CATALOG</span><h2>Explore the courses</h2></div><Link to="/courses">View all courses →</Link></div>
        <div className="academy-course-grid">{courses.map((item) => <CourseCard key={item.slug} course={item} />)}</div>
      </section>}

      {location.pathname.startsWith("/courses/") && (course ? <section className="academy-section">
        <Link className="academy-back" to="/courses">← All courses</Link>
        <div className="academy-course-heading"><span className="academy-eyebrow">{course.lessons.length} SHORT LESSONS</span><h1>{course.title}</h1>
          <p>A guided introduction with a short knowledge check after each lesson.</p>
          {user && <div className="academy-progress"><span>{completedForCourse} of {course.lessons.length} lessons complete</span><div className="academy-progress-track"><i style={{ width: `${Math.min(100, (completedForCourse / course.lessons.length) * 100)}%` }} /></div></div>}
        </div>
        <div className="academy-lesson-list">{course.lessons.map((lesson, index) => <article key={lesson} className="academy-lesson">
          <span className="academy-lesson-number">{String(index + 1).padStart(2, "0")}</span><div><h3>{lesson}</h3><p>Read the lesson overview and check your understanding.</p>
          <form id={`quiz-${index + 1}`} onSubmit={(event) => submitQuiz(event, course, lesson)} className="academy-quiz">
            <label>{quizQuestion.prompt}<select required value={answer} onChange={(event) => { setAnswer(event.target.value); setScore(null); }}><option value="">Choose an answer</option>{quizQuestion.options.map((option, optionIndex) => <option value={optionIndex} key={option}>{option}</option>)}</select></label>
            <button type="submit" className="academy-small-button">Check answer</button>
            {score !== null && <span className={score ? "academy-correct" : "academy-incorrect"}>{score}% — {score ? (user ? "Lesson complete!" : "Correct. Sign in to save progress.") : "Try again."}</span>}
          </form></div></article>)}</div>
      </section> : <section className="academy-section"><h1>Course not found</h1><Link to="/courses">Browse courses</Link></section>)}

      {location.pathname === "/login" && <section className="academy-auth"><span className="academy-eyebrow">WELCOME BACK</span><h1>Log in to your account</h1><form onSubmit={(event) => submitAuth(event, "login")}><label>Username<input name="username" required autoComplete="username" /></label><label>Password<input name="password" type="password" required autoComplete="current-password" /></label><button className="academy-button">Log in</button></form><p>New here? <Link to="/register">Create an account</Link></p></section>}

      {location.pathname === "/register" && <section className="academy-auth"><span className="academy-eyebrow">START LEARNING</span><h1>Create your account</h1><form onSubmit={(event) => submitAuth(event, "register")}><label>Username<input name="username" required minLength="3" maxLength="80" pattern="[A-Za-z0-9_.-]+" autoComplete="username" /></label><label>Password<input name="password" type="password" required minLength="12" maxLength="72" autoComplete="new-password" /><small>Use 12+ characters and at least three character types (lowercase, uppercase, digits, symbols).</small></label><button className="academy-button">Create account</button></form><p>Already registered? <Link to="/login">Log in</Link></p></section>}

      {location.pathname === "/progress" && <section className="academy-section"><span className="academy-eyebrow">YOUR LEARNING</span><h1>My Progress</h1>{user ? courses.map((item) => {
        const done = progress.filter((entry) => entry.course_slug === item.slug).length;
        return <Link className="academy-progress-row" to={`/courses/${item.slug}`} key={item.slug}><span><b>{item.title}</b><small>{done} of {item.lessons.length} lessons</small></span><span className="academy-progress-track"><i style={{ width: `${(done / item.lessons.length) * 100}%` }} /></span></Link>;
      }) : <p>Log in to view your saved course progress. <Link to="/login">Log in</Link></p>}</section>}

      {location.pathname === "/profile" && <section className="academy-auth"><span className="academy-eyebrow">ACCOUNT</span><h1>Profile</h1>{user ? <><p>Signed in as <b>{user.username}</b></p><p>Account type: Learner</p></> : <p>Log in to view your profile. <Link to="/login">Log in</Link></p>}</section>}
    </main>
    <footer className="academy-footer">{ACADEMY_NAME} <span>•</span> Learn something new today.</footer>
  </div>;
}
