const express = require("express");
const cors = require("cors");
const mongoose = require("mongoose");
const dotenv = require("dotenv");
const bcrypt = require("bcryptjs");
const jwt = require("jsonwebtoken");

dotenv.config();

const app = express();

app.use(cors());
app.use(express.json());

// DATABASE CONNECTION
mongoose
  .connect(process.env.MONGO_URI)
  .then(async () => {
    console.log("Connected to MongoDB");
    // Safely drop legacy unique index on `orderId` if it exists
    try {
      await mongoose.connection.db.collection("orders").dropIndex("orderId_1");
      console.log("Dropped legacy orderId_1 index");
    } catch (e) {
      // Index doesn't exist — safe to ignore
    }
  })
  .catch((err) => console.error("MongoDB connection error:", err));

// HEALTH CHECK (for Vercel)
app.get("/", (req, res) => {
  res.json({ success: true, message: "ShoppingZone API is running!" });
});

// USER SCHEMA
const UserSchema = new mongoose.Schema({
  name: String,
  email: {
    type: String,
    unique: true
  },
  password: String,
  role: {
    type: String,
    default: "user"
  }
});

const User = mongoose.model("User", UserSchema);

// PRODUCT SCHEMA
const ProductSchema = new mongoose.Schema({
  name: String,
  category: String,
  price: String,
  discountedPrice: String,
  offerPercentage: String,
  ratings: Number,
  ratingUsers: Number,
  image: String,
  description: String,
  stock: String
});

const Product = mongoose.model("Product", ProductSchema);

// ORDER SCHEMA
const OrderSchema = new mongoose.Schema(
  {
    OrderId: Number,
    ProductName: String,
    OrderPrice: String,
    Status: {
      type: String,
      default: "Order Placed"
    },
    customerName: String,
    phone: String,
    address: String,
    payment: String,
    userId: {
      type: mongoose.Schema.Types.ObjectId,
      ref: "User",
      required: true
    },
    productId: String
  },
  { timestamps: true }
);

const Order = mongoose.model("Order", OrderSchema);

// CREATE JWT TOKEN
const createToken = (user) => {
  return jwt.sign(
    {
      id: user._id,
      role: user.role
    },
    process.env.JWT_SECRET,
    { expiresIn: "1d" }
  );
};

// AUTHENTICATION MIDDLEWARE
const verifyToken = (req, res, next) => {
  const token = req.headers.authorization;

  if (!token) {
    return res.status(401).json({ message: "Please login first" });
  }

  jwt.verify(token.split(" ")[1], process.env.JWT_SECRET, (err, decoded) => {
    if (err) {
      return res.status(401).json({ message: "Invalid or expired token" });
    }
    req.user = decoded;
    next();
  });
};

// ADMIN MIDDLEWARE
const verifyAdmin = (req, res, next) => {
  if (req.user.role !== "admin") {
    return res.status(403).json({ message: "Admin access only" });
  }
  next();
};

// USER REGISTER
app.post("/register", async (req, res) => {
  try {
    const { name, email, password } = req.body;

    if (!name || !email || !password) {
      return res.status(400).json({ message: "All fields are required" });
    }

    const existingUser = await User.findOne({ email });
    if (existingUser) {
      return res.status(400).json({ message: "Email already registered" });
    }

    const hashedPassword = await bcrypt.hash(password, 10);

    const user = await User.create({
      name,
      email,
      password: hashedPassword,
      role: "user"
    });

    res.status(201).json({
      success: true,
      message: "Registration successful",
      user: {
        id: user._id,
        name: user.name,
        email: user.email,
        role: user.role
      }
    });
  } catch (err) {
    res.status(500).json({ message: err.message || "Registration failed" });
  }
});

// USER LOGIN
app.post("/login", async (req, res) => {
  try {
    const { email, password } = req.body;

    const user = await User.findOne({ email });
    if (!user) {
      return res.status(401).json({ message: "Invalid email or password" });
    }

    const match = await bcrypt.compare(password, user.password);
    if (!match) {
      return res.status(401).json({ message: "Invalid email or password" });
    }

    const token = createToken(user);

    res.json({
      success: true,
      token,
      user: {
        id: user._id,
        name: user.name,
        email: user.email,
        role: user.role
      }
    });
  } catch (err) {
    res.status(500).json({ message: err.message || "Login failed" });
  }
});

// ADMIN LOGIN
app.post("/admin-login", async (req, res) => {
  try {
    const { email, password } = req.body;

    if (
      email !== process.env.ADMIN_EMAIL ||
      password !== process.env.ADMIN_PASSWORD
    ) {
      return res.status(401).json({ message: "Invalid admin credentials" });
    }

    let admin = await User.findOne({
      email: process.env.ADMIN_EMAIL,
      role: "admin"
    });

    if (!admin) {
      const hashedPassword = await bcrypt.hash(password, 10);
      admin = await User.create({
        name: "Administrator",
        email,
        password: hashedPassword,
        role: "admin"
      });
    }

    const token = createToken(admin);

    res.json({
      success: true,
      token,
      user: {
        id: admin._id,
        name: admin.name,
        email: admin.email,
        role: admin.role
      }
    });
  } catch (err) {
    res.status(500).json({ message: err.message || "Admin login failed" });
  }
});

// GET ALL PRODUCTS - PUBLIC
app.get("/addProduct", async (req, res) => {
  try {
    const products = await Product.find();
    res.json(products);
  } catch (err) {
    res.status(500).json({ message: err.message || "Failed to load products" });
  }
});

// ADD PRODUCT - ADMIN ONLY
app.post("/addProduct", verifyToken, verifyAdmin, async (req, res) => {
  try {
    const product = await Product.create(req.body);
    res.status(201).json({ success: true, data: product });
  } catch (err) {
    res.status(500).json({ message: err.message || "Failed to add product" });
  }
});

// UPDATE PRODUCT - ADMIN ONLY
app.put("/addProduct/:id", verifyToken, verifyAdmin, async (req, res) => {
  try {
    const updated = await Product.findByIdAndUpdate(req.params.id, req.body, {
      new: true,
      runValidators: true
    });
    res.json(updated);
  } catch (err) {
    res.status(500).json({ message: err.message || "Failed to update product" });
  }
});

// DELETE PRODUCT - ADMIN ONLY
app.delete("/addProduct/:id", verifyToken, verifyAdmin, async (req, res) => {
  try {
    await Product.findByIdAndDelete(req.params.id);
    res.json({ success: true, message: "Product deleted" });
  } catch (err) {
    res.status(500).json({ message: err.message || "Failed to delete product" });
  }
});

// PLACE ORDER - LOGGED-IN USER
app.post("/orders", verifyToken, async (req, res) => {
  try {
    const order = await Order.create({
      OrderId: req.body.OrderId || Date.now(),
      ProductName: req.body.ProductName,
      OrderPrice: req.body.OrderPrice,
      Status: req.body.Status || "Order Placed",
      customerName: req.body.customerName,
      phone: req.body.phone,
      address: req.body.address,
      payment: req.body.payment,
      userId: req.user.id,
      productId: req.body.productId
    });

    res.status(201).json({
      success: true,
      message: "Order placed successfully",
      data: order
    });
  } catch (err) {
    console.error("Order error:", err);
    res.status(500).json({ message: err.message || "Failed to place order" });
  }
});

// CUSTOMER - VIEW OWN ORDERS
app.get("/my-orders", verifyToken, async (req, res) => {
  try {
    const orders = await Order.find({ userId: req.user.id }).sort({
      createdAt: -1
    });
    res.json(orders);
  } catch (err) {
    res.status(500).json({ message: err.message || "Failed to load orders" });
  }
});

// ADMIN - VIEW ALL ORDERS
app.get("/orders", verifyToken, verifyAdmin, async (req, res) => {
  try {
    const orders = await Order.find()
      .populate("userId", "name email")
      .sort({ createdAt: -1 });
    res.json(orders);
  } catch (err) {
    res.status(500).json({ message: err.message || "Failed to load orders" });
  }
});

// ADMIN - UPDATE ORDER STATUS
app.put("/orders/:id", verifyToken, verifyAdmin, async (req, res) => {
  try {
    const updated = await Order.findByIdAndUpdate(
      req.params.id,
      { Status: req.body.Status },
      { new: true }
    );
    res.json(updated);
  } catch (err) {
    res.status(500).json({ message: err.message || "Failed to update order" });
  }
});

// SERVER (local development only; Vercel uses module.exports)
const PORT = process.env.PORT || 5000;
if (process.env.NODE_ENV !== "production") {
  app.listen(PORT, () => {
    console.log(`Server running on port ${PORT}`);
  });
}

module.exports = app;