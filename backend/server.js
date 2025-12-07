import express from "express";
import cors from "cors";
import bcrypt from "bcryptjs";
import jwt from "jsonwebtoken";

const app = express();
app.use(cors());
app.use(express.json());

// ⚙️ Fake user DB üçün sadə massiv
const users = [
  {
    id: 1,
    name: "Admin",
    email: "admin@mail.com",
    password: bcrypt.hashSync("123456", 10), // şifrəni hash-lə
  },
];

// 🔐 Gizli açarlar (realda .env faylda saxlanır)
const ACCESS_SECRET = "myaccesssecretkey";
const REFRESH_SECRET = "myrefreshsecretkey";

// 🔹 LOGIN
app.post("/api/auth/login", (req, res) => {
  const { email, password } = req.body;
  const user = users.find((u) => u.email === email);
  if (!user) return res.status(400).json({ message: "İstifadəçi tapılmadı" });

  const isPass = bcrypt.compareSync(password, user.password);
  if (!isPass) return res.status(400).json({ message: "Şifrə səhvdir" });

  const accessToken = jwt.sign({ id: user.id }, ACCESS_SECRET, { expiresIn: "15m" });
  const refreshToken = jwt.sign({ id: user.id }, REFRESH_SECRET, { expiresIn: "7d" });

  res.json({ accessToken, refreshToken, user: { id: user.id, name: user.name, email: user.email } });
});

// 🔹 REFRESH TOKEN
app.post("/api/auth/refresh", (req, res) => {
  const { refreshToken } = req.body;
  if (!refreshToken) return res.status(401).json({ message: "Refresh token yoxdur" });

  try {
    const decoded = jwt.verify(refreshToken, REFRESH_SECRET);
    const newAccess = jwt.sign({ id: decoded.id }, ACCESS_SECRET, { expiresIn: "15m" });
    res.json({ accessToken: newAccess });
  } catch {
    res.status(401).json({ message: "Refresh token etibarsızdır" });
  }
});

// 🔹 TOKEN YOXLAYAN middleware
function verifyAccess(req, res, next) {
  const header = req.headers.authorization;
  if (!header) return res.status(401).json({ message: "Token yoxdur" });

  const token = header.split(" ")[1];
  try {
    const decoded = jwt.verify(token, ACCESS_SECRET);
    req.user = decoded;
    next();
  } catch {
    return res.status(401).json({ message: "Token etibarsızdır və ya vaxtı bitib" });
  }
}

// 🔹 Qorunan route
app.get("/api/user/me", verifyAccess, (req, res) => {
  const user = users.find((u) => u.id === req.user.id);
  res.json({ id: user.id, name: user.name, email: user.email });
});

app.listen(3000, () => console.log("✅ Backend işləyir: http://localhost:3000"));
