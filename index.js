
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

mongoose.connect(process.env.MONGO_URI)
.then(() => console.log("Connected to MongoDB"))
.catch((err) => console.log(err));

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

const OrderSchema = new mongoose.Schema({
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
}, { timestamps: true });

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
        return res.status(401).json({
            message: "Please login first"
        });
    }

    jwt.verify(
        token.split(" ")[1],
        process.env.JWT_SECRET,
        (err, decoded) => {

            if (err) {
                return res.status(401).json({
                    message: "Invalid or expired token"
                });
            }

            req.user = decoded;
            next();
        }
    );
};

// ADMIN MIDDLEWARE

const verifyAdmin = (req, res, next) => {

    if (req.user.role !== "admin") {
        return res.status(403).json({
            message: "Admin access only"
        });
    }

    next();
};

// USER REGISTER

app.post("/register", async (req, res) => {

    const { name, email, password } = req.body;

    if (!name || !email || !password) {
        return res.status(400).json({
            message: "All fields are required"
        });
    }

    const existingUser = await User.findOne({ email });

    if (existingUser) {
        return res.status(400).json({
            message: "Email already registered"
        });
    }

    const hashedPassword = await bcrypt.hash(password, 10);

    const user = await User.create({
        name,
        email,
        password: hashedPassword,
        role: "user"
    });

    res.json({
        success: true,
        message: "Registration successful",
        user: {
            id: user._id,
            name: user.name,
            email: user.email,
            role: user.role
        }
    });
});

// USER LOGIN

app.post("/login", async (req, res) => {

    const { email, password } = req.body;

    const user = await User.findOne({ email });

    if (!user) {
        return res.status(401).json({
            message: "Invalid email or password"
        });
    }

    const match = await bcrypt.compare(
        password,
        user.password
    );

    if (!match) {
        return res.status(401).json({
            message: "Invalid email or password"
        });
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
});

// ADMIN LOGIN

app.post("/admin-login", async (req, res) => {

    const { email, password } = req.body;

    if (
        email !== process.env.ADMIN_EMAIL ||
        password !== process.env.ADMIN_PASSWORD
    ) {
        return res.status(401).json({
            message: "Invalid admin credentials"
        });
    }

    let admin = await User.findOne({
        email: process.env.ADMIN_EMAIL,
        role: "admin"
    });

    if (!admin) {
        const hashedPassword = await bcrypt.hash(
            password,
            10
        );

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
});

// GET ALL PRODUCTS - PUBLIC

app.get("/addProduct", async (req, res) => {

    const products = await Product.find();

    res.json(products);
});

// ADD PRODUCT - ADMIN ONLY

app.post(
    "/addProduct",
    verifyToken,
    verifyAdmin,
    async (req, res) => {

        const product = await Product.create(req.body);

        res.json({
            success: true,
            data: product
        });
    }
);

// UPDATE PRODUCT - ADMIN ONLY

app.put(
    "/addProduct/:id",
    verifyToken,
    verifyAdmin,
    async (req, res) => {

        const updated = await Product.findByIdAndUpdate(
            req.params.id,
            req.body,
            { new: true, runValidators: true }
        );

        res.json(updated);
    }
);

// DELETE PRODUCT - ADMIN ONLY

app.delete(
    "/addProduct/:id",
    verifyToken,
    verifyAdmin,
    async (req, res) => {

        await Product.findByIdAndDelete(req.params.id);

        res.json({
            success: true,
            message: "Product deleted"
        });
    }
);

// PLACE ORDER - LOGGED-IN USER

app.post("/orders", verifyToken, async (req, res) => {

    const order = await Order.create({
        ...req.body,
        userId: req.user.id
    });

    res.json({
        success: true,
        data: order
    });
});

// CUSTOMER - VIEW OWN ORDERS

app.get("/my-orders", verifyToken, async (req, res) => {

    const orders = await Order.find({
        userId: req.user.id
    }).sort({ createdAt: -1 });

    res.json(orders);
});

// ADMIN - VIEW ALL ORDERS

app.get(
    "/orders",
    verifyToken,
    verifyAdmin,
    async (req, res) => {

        const orders = await Order.find()
            .populate("userId", "name email")
            .sort({ createdAt: -1 });

        res.json(orders);
    }
);

// ADMIN - UPDATE ORDER STATUS

app.put(
    "/orders/:id",
    verifyToken,
    verifyAdmin,
    async (req, res) => {

        const updated = await Order.findByIdAndUpdate(
            req.params.id,
            { Status: req.body.Status },
            { new: true }
        );

        res.json(updated);
    }
);
app.post("/orders", verifyToken, async (req, res) => {

    const order = await Order.create({
        ...req.body,
        userId: req.user.id
    });

    res.status(201).json({
        success: true,
        message: "Order placed successfully",
        data: order
    });

});

// SERVER

const PORT = process.env.PORT || 5000;

app.listen(PORT, () => {
    console.log(`Server running on port ${PORT}`);
});
