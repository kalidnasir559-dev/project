const express = require('express');
const mongoose = require('mongoose');
const bcrypt = require('bcryptjs');
const jwt = require('jsonwebtoken');
const cors = require('cors');
const crypto = require('crypto');
const nodemailer = require('nodemailer');
const helmet = require('helmet');
const morgan = require('morgan');
const rateLimit = require('express-rate-limit');
const mongoSanitize = require('express-mongo-sanitize');
const cookieParser = require('cookie-parser');
const csurf = require('csurf');
const { body, validationResult } = require('express-validator');
const multer = require('multer');
const path = require('path');
const fs = require('fs');
const cluster = require('cluster');
const os = require('os');

function escapeXss(value) {
    if (typeof value !== 'string') return value;
    return value
        .replace(/&/g, '&amp;')
        .replace(/</g, '&lt;')
        .replace(/>/g, '&gt;')
        .replace(/"/g, '&quot;')
        .replace(/'/g, '&#39;');
}

function sanitizeObject(obj) {
    if (Array.isArray(obj)) {
        return obj.map(sanitizeObject);
    }
    if (obj && typeof obj === 'object') {
        Object.keys(obj).forEach((key) => {
            obj[key] = sanitizeObject(obj[key]);
        });
        return obj;
    }
    return escapeXss(obj);
}

require('dotenv').config();

const app = express();
app.disable('x-powered-by');
app.use(helmet());
app.use(express.json({ limit: '10kb' }));
app.use(express.urlencoded({ extended: true, limit: '10kb' }));
app.use(express.static('.'));
app.use(cookieParser());
app.use((req, res, next) => {
    if (req.body && typeof req.body === 'object') {
        mongoSanitize.sanitize(req.body);
        sanitizeObject(req.body);
    }
    if (req.params && typeof req.params === 'object') {
        mongoSanitize.sanitize(req.params);
        sanitizeObject(req.params);
    }
    if (req.query && typeof req.query === 'object') {
        mongoSanitize.sanitize(req.query);
        sanitizeObject(req.query);
    }
    next();
});
app.use(express.static(path.join(__dirname), { dotfiles: 'ignore' }));

const localhostOriginPattern = /^https?:\/\/(localhost|127\.0\.0\.1)(:\d+)?$/i;
// Typical LAN dev (Live Server, etc.) when NODE_ENV is not production
const privateLanOriginPattern = /^https?:\/\/(192\.168\.\d{1,3}\.\d{1,3}|10\.\d{1,3}\.\d{1,3}\.\d{1,3}|172\.(1[6-9]|2\d|3[0-1])\.\d{1,3}\.\d{1,3})(:\d+)?$/i;

const extraAllowedOrigins = new Set(
    (process.env.ALLOWED_ORIGINS || '')
    
        .split(',')
        .map((entry) => entry.trim())
        .filter(Boolean)
);

function isAllowedOrigin(origin) {
    if (!origin || origin === 'null') return true;
    if (localhostOriginPattern.test(origin)) return true;
    if (extraAllowedOrigins.has(origin)) return true;
    if (process.env.NODE_ENV !== 'production' && privateLanOriginPattern.test(origin)) return true;
    return false;
}

app.use(cors({
    origin(origin, callback) {
        if (isAllowedOrigin(origin)) {
            callback(null, true);
            return;
        }

        console.log("CORS Denied for:", origin);
        callback(new Error('CORS origin denied'));
    },
    credentials: true,
    methods: ['GET', 'POST', 'PUT', 'DELETE', 'OPTIONS'],
    allowedHeaders: ['Content-Type', 'Authorization', 'X-CSRF-Token']
}));

const generalLimiter = rateLimit({
    windowMs: 15 * 60 * 1000,
    max: 150,
    standardHeaders: true,
    legacyHeaders: false,
    message: 'Too many requests from this IP, please try again later.'
});

const loginLimiter = rateLimit({
    windowMs: 15 * 60 * 1000,
    max: 10,
    standardHeaders: true,
    legacyHeaders: false,
    message: 'Too many login attempts. Please wait 15 minutes.'
});

const forgotLimiter = rateLimit({
    windowMs: 15 * 60 * 1000,
    max: 5,
    standardHeaders: true,
    legacyHeaders: false,
    message: 'Too many password reset requests. Please try again later.'
});

app.use(generalLimiter);
app.use(morgan('combined'));

const csrfProtection = csurf({ cookie: true });

const uploadDir = path.join(__dirname, 'uploads');
if (!fs.existsSync(uploadDir)) {
    fs.mkdirSync(uploadDir, { recursive: true });
}

const upload = multer({
    storage: multer.diskStorage({
        destination: (req, file, cb) => cb(null, uploadDir),
        filename: (req, file, cb) => {
            const safeName = file.originalname.replace(/[^a-zA-Z0-9.\-_\.]/g, '_');
            cb(null, `${Date.now()}-${safeName}`);
        }
    }),
    limits: { fileSize: 10 * 1024 * 1024 },
    fileFilter: (req, file, cb) => {
        const allowedTypes = [
            'application/pdf',
            'application/msword',
            'application/vnd.openxmlformats-officedocument.wordprocessingml.document',
            'image/jpeg',
            'image/png'
        ];
        cb(null, allowedTypes.includes(file.mimetype));
    }
});

const authenticate = (req, res, next) => {
    const authHeader = req.headers.authorization;
    if (!authHeader || !authHeader.startsWith('Bearer ')) {
        return res.status(401).json({ message: 'Authentication required.' });
    }

    const token = authHeader.split(' ')[1];
    try {
        const payload = jwt.verify(token, process.env.JWT_SECRET || 'change_this_in_env');
        req.user = payload;
        next();
    } catch (err) {
        return res.status(401).json({ message: 'Invalid or expired token.' });
    }
};

const authorizeRole = (role) => (req, res, next) => {
    if (!req.user || req.user.role !== role) {
        return res.status(403).json({ message: 'Access denied.' });
    }
    next();
};

const buildNotificationFilter = (user) => {
    if (user.role === 'admin') {
        return { recipientRole: 'admin' };
    }

    return {
        recipientRole: 'student',
        recipientStudentId: user.studentId
    };
};

const createNotification = async ({ recipientRole, recipientStudentId = '', title, message, type = 'info', relatedMessageId = null, includeCredentials = false, credentials = null }) => {
    try {
        const notification = new Notification({
            recipientRole,
            recipientStudentId,
            title,
            message,
            type,
            relatedMessageId,
            includeCredentials,
            credentials: credentials || { studentId: '', password: '' }
        });

        const savedNotification = await notification.save();
        return savedNotification;
    } catch (error) {
        console.error('❌ Error creating notification:', error);
        throw error;
    }
};

const sendPasswordEmail = async (userEmail, generatedPassword) => {
    const mailOptions = {
        from: process.env.EMAIL_USER,
        to: userEmail,
        subject: 'AUWCMSJ Account Credentials',
        text: `Baga nagaan dhufte! Password keessan: ${generatedPassword}\n\nPlease keep it safe and change it after you login.`
    };
    return transporter.sendMail(mailOptions);
};

// --- User & app models ---
const userSchema = new mongoose.Schema({
    studentId: { type: String, required: true, unique: true, trim: true },
    name: { type: String, required: true },
    email: { type: String },
    password: { type: String, required: true },
    role: { type: String, enum: ['student', 'admin'], default: 'student' },
    status: { type: String, enum: ['pending', 'active', 'blocked'], default: 'pending' },
    eName: { type: String },
    ePhone: { type: String },
    eRel: { type: String },
    fName: { type: String },
    fPhone: { type: String },
    fRel: { type: String },
    academicSkill: { type: String },
    spiritualSkill: { type: String },
    contribution: { type: String },
    createdAt: { type: Date, default: Date.now }
});

const User = mongoose.model('User', userSchema);

const announcementSchema = new mongoose.Schema({
    key: { type: String, required: true, unique: true, default: 'dashboard-announcement' },
    content: { type: String, default: '' }
}, { timestamps: true });

const Announcement = mongoose.model('Announcement', announcementSchema);

const adminMessageSchema = new mongoose.Schema({
    senderStudentId: { type: String, required: true, trim: true },
    senderName: { type: String, required: true, trim: true },
    type: { type: String, enum: ['progress', 'comment'], default: 'comment' },
    level: { type: String, default: '' },
    text: { type: String, required: true, trim: true },
    status: { type: String, enum: ['new', 'reviewed', 'replied'], default: 'new' },
    adminReply: { type: String, default: '' },
    reviewedAt: { type: Date, default: null },
    repliedAt: { type: Date, default: null }
}, { timestamps: true });

const notificationSchema = new mongoose.Schema({
    recipientRole: { type: String, enum: ['admin', 'student'], required: true },
    recipientStudentId: { type: String, default: '' },
    title: { type: String, required: true, trim: true },
    message: { type: String, required: true, trim: true },
    type: { type: String, default: 'info', trim: true },
    isRead: { type: Boolean, default: false },
    relatedMessageId: { type: mongoose.Schema.Types.ObjectId, ref: 'AdminMessage', default: null },
    includeCredentials: { type: Boolean, default: false },
    credentials: {
        studentId: { type: String, default: '' },
        password: { type: String, default: '' }
    }
}, { timestamps: true });

const AdminMessage = mongoose.model('AdminMessage', adminMessageSchema);
const Notification = mongoose.model('Notification', notificationSchema);

const ContactEmergency = mongoose.model('ContactEmergency', new mongoose.Schema({
    universityId: { type: String, required: true },
    eName: String, 
    ePhone: String, 
    eRel: String,
    fName: String, 
    fPhone: String, 
    fRel: String
}));

// Create default accounts for first run (only in primary process)
const createDefaultAccounts = async () => {
    try {
        // Only run in primary process to avoid duplication
        if (!cluster.isPrimary) {
            return;
        }

        const adminExists = await User.findOne({ studentId: 'ADMIN001' });
        if (!adminExists) {
            const hashedPw = await bcrypt.hash('admin123', 10);
            const defaultAdmin = new User({
                studentId: 'ADMIN001',
                name: 'Default Admin',
                email: 'admin@auwcmsj.com',
                password: hashedPw,
                role: 'admin',
                status: 'active'
            });
            try {
                await defaultAdmin.save();
                console.log('Default admin created: ID=ADMIN001, Password=admin123');
            } catch (saveError) {
                if (saveError.code === 11000) {
                    console.log('Default admin already exists: ID=ADMIN001');
                } else {
                    console.error('Error creating default admin:', saveError);
                }
            }
        }

        const testStudentId = 'STU001';
        const studentExists = await User.findOne({ studentId: testStudentId });
        if (!studentExists) {
            const studentHashedPw = await bcrypt.hash('student123', 10);
            const defaultStudent = new User({
                studentId: testStudentId,
                name: 'Test Student',
                email: 'student@auwcmsj.com',
                password: studentHashedPw,
                role: 'student',
                status: 'active'
            });
            try {
                await defaultStudent.save();
                console.log('Default student created: ID=STU001, Password=student123');
            } catch (saveError) {
                if (saveError.code === 11000) {
                    console.log('Default student already exists: ID=STU001');
                } else {
                    console.error('Error creating default student:', saveError);
                }
            }
        }
    } catch (err) {
        console.error('Error creating default accounts:', err);
    }
};

// 3. NODEMAILER
const transporter = nodemailer.createTransport({
    service: 'gmail',
    auth: {
        user: process.env.EMAIL_USER,
        pass: process.env.EMAIL_PASS
    }
});

// 4. API ENDPOINTS
app.post('/api/register-step1', [
    body('universityId').trim().notEmpty().withMessage('University ID is required.').escape(),
    body('email').trim().isEmail().withMessage('Valid email is required.').normalizeEmail(),
    body('fullName').trim().notEmpty().withMessage('Full name is required.').escape()
], async (req, res) => {
    const errors = validationResult(req);
    if (!errors.isEmpty()) {
        return res.status(400).json({ errors: errors.array() });
    }

    try {
        const { universityId, email, fullName } = req.body;
        console.log("Register Step 1 attempt for ID:", universityId);
        const existing = await User.findOne({ studentId: universityId });
        if (existing) {
            console.log("Existing user found with status:", existing.status, "password:", existing.password);
            if (existing.status === 'pending' || existing.password === 'temporary_until_step2') {
                existing.name = fullName;
                existing.email = email;
                existing.password = "temporary_until_step2";
                existing.status = 'pending';
                await existing.save();
                console.log("Updated existing pending user");
                return res.status(200).json({ message: "Step 1 updated. Continue to the next step." });
            }
            console.log("Rejecting because status is:", existing.status);
            return res.status(400).json({ message: "ID is already registered!" });
        }

        const newUser = new User({
            studentId: universityId,
            name: fullName,
            email: email,
            password: "temporary_until_step2",
            status: 'pending'
        });
        await newUser.save();
        res.status(200).json({ message: "Step 1 saved!" });
    } catch (err) {
        res.status(500).json({ message: err.message });
    }
});

app.post('/api/register-step2', [
    body('universityId').trim().notEmpty().withMessage('University ID is required.').escape(),
    body('eName').trim().notEmpty().withMessage('Emergency contact name is required.').escape(),
    body('ePhone').trim().notEmpty().withMessage('Emergency contact phone is required.'),
    body('fName').trim().notEmpty().withMessage('Family contact name is required.').escape(),
    body('fPhone').trim().notEmpty().withMessage('Family contact phone is required.')
], async (req, res) => {
    const errors = validationResult(req);
    if (!errors.isEmpty()) {
        return res.status(400).json({ errors: errors.array() });
    }

    try {
        const data = req.body;
        console.log("Ragaa Step 2 irraa dhufe:", data);

        if (!data.universityId) {
            return res.status(400).json({ error: "Student ID not found. Please try again from Step 1." });
        }

        const newData = new ContactEmergency(data);
        await newData.save();

        const generatedPassword = crypto.randomBytes(4).toString('hex');
        const hashedPw = await bcrypt.hash(generatedPassword, 10);

        const updatedUser = await User.findOneAndUpdate(
            { studentId: data.universityId },
            {
                password: hashedPw,
                eName: data.eName || "",
                ePhone: data.ePhone || "",
                eRel: data.eRel || "",
                fName: data.fName || "",
                fPhone: data.fPhone || "",
                fRel: data.fRel || ""
            },
            { new: true }
        );

        if (!updatedUser) {
            return res.status(404).json({ error: "User with this ID not found in User collection." });
        }

        if (updatedUser.email) {
            try {
                await sendPasswordEmail(updatedUser.email, generatedPassword);
            } catch (emailErr) {
                console.error("Email sending failed:", emailErr);
            }
        }

        res.status(200).json({ message: "Step 2 Completed!" });

    } catch (err) {
        console.error("DATABASE ERROR:", err);
        res.status(500).json({ error: err.message });
    }
});

app.post('/api/skills', async (req, res) => {
    try {
        const { universityId, academicSkill, spiritualSkill, contribution } = req.body;

        if (!universityId) {
            return res.status(400).json({ message: "University ID is required." });
        }

        const updatedUser = await User.findOneAndUpdate(
            { studentId: universityId },
            {
                academicSkill: academicSkill || "",
                spiritualSkill: spiritualSkill || "",
                contribution: contribution || ""
            },
            { new: true }
        );

        if (!updatedUser) {
            return res.status(404).json({ message: "Student not found." });
        }

        res.status(200).json({ message: "Skills saved successfully." });
    } catch (err) {
        res.status(500).json({ message: err.message });
    }
});

app.post('/api/login', loginLimiter, [
    body('studentId').trim().notEmpty().withMessage('Student ID is required.').escape(),
    body('password').notEmpty().withMessage('Password is required.')
], async (req, res) => {
    const errors = validationResult(req);
    if (!errors.isEmpty()) {
        return res.status(400).json({ errors: errors.array() });
    }

    try {
        const { studentId, password } = req.body;
        const user = await User.findOne({ studentId });
        if (!user) return res.status(400).json({ message: "ID not found!" });
        if (user.status !== 'active') return res.status(403).json({ message: "Admin approval required!" });
        const isMatch = await bcrypt.compare(password, user.password);
        if (!isMatch) return res.status(400).json({ message: "Password incorrect!" });

        const token = jwt.sign(
            { userId: user._id, studentId: user.studentId, role: user.role },
            process.env.JWT_SECRET || "change_this_in_env",
            { expiresIn: "2h" }
        );

        res.json({ message: "Success", name: user.name, role: user.role, token, studentId: user.studentId });
    } catch (err) {
        res.status(500).json({ message: "Server Error" });
    }
});

app.post('/api/forgot-password', forgotLimiter, [
    body('studentId').optional().trim().escape(),
    body('email').optional().isEmail().withMessage('Valid email is required.').normalizeEmail()
], async (req, res) => {
    const errors = validationResult(req);
    if (!errors.isEmpty()) {
        return res.status(400).json({ errors: errors.array() });
    }

    try {
        const { studentId, email } = req.body;
        if (!studentId && !email) {
            return res.status(400).json({ message: "Student ID or email is required." });
        }

        const query = studentId ? { studentId } : { email };
        const user = await User.findOne(query);
        if (!user) {
            return res.status(404).json({ message: "User not found." });
        }
        if (!user.email) {
            return res.status(400).json({ message: "Email not valid. Please contact admin." });
        }

        const generatedPassword = crypto.randomBytes(4).toString('hex');
        await sendPasswordEmail(user.email, generatedPassword);

        const hashedPw = await bcrypt.hash(generatedPassword, 10);
        user.password = hashedPw;
        await user.save();

        res.status(200).json({ message: "New password sent to your email." });
    } catch (err) {
        console.error("Forgot Password Error:", err);
        res.status(500).json({ message: err.message || "Password sending failed." });
    }
});

app.get('/api/csrf-token', csrfProtection, (req, res) => {
    const token = req.csrfToken();
    res.cookie('XSRF-TOKEN', token, {
        httpOnly: false,
        secure: process.env.NODE_ENV === 'production',
        sameSite: 'Strict'
    });
    res.json({ csrfToken: token });
});

app.get('/api/announcement', async (req, res) => {
    try {
        const announcement = await Announcement.findOne({ key: 'dashboard-announcement' }).lean();
        res.status(200).json({
            content: announcement?.content || '',
            updatedAt: announcement?.updatedAt || null
        });
    } catch (err) {
        res.status(500).json({ message: 'Announcement could not be loaded.' });
    }
});

app.put('/api/admin/announcement', authenticate, authorizeRole('admin'), [
    body('content').trim().notEmpty().withMessage('Announcement content is required.').escape()
], async (req, res) => {
    const errors = validationResult(req);
    if (!errors.isEmpty()) {
        return res.status(400).json({ errors: errors.array() });
    }

    try {
        const announcement = await Announcement.findOneAndUpdate(
            { key: 'dashboard-announcement' },
            { content: req.body.content },
            { new: true, upsert: true, setDefaultsOnInsert: true }
        );

        res.status(200).json({
            message: 'Announcement updated successfully.',
            content: announcement.content,
            updatedAt: announcement.updatedAt
        });
    } catch (err) {
        res.status(500).json({ message: 'Announcement update failed.' });
    }
});

app.get('/api/notifications', authenticate, async (req, res) => {
    try {
        const filter = buildNotificationFilter(req.user);
        console.log('Fetching notifications for user:', req.user, 'filter:', filter);
        const notifications = await Notification.find(filter).sort({ createdAt: -1 }).limit(30).lean();
        const unreadCount = await Notification.countDocuments({ ...filter, isRead: false });
        console.log(`Found ${notifications.length} notifications, ${unreadCount} unread`);

        res.status(200).json({ notifications, unreadCount });
    } catch (err) {
        console.error('Notification fetch error:', err);
        res.status(500).json({ message: 'Notifications could not be loaded.' });
    }
});

app.put('/api/notifications/read', authenticate, async (req, res) => {
    try {
        const filter = buildNotificationFilter(req.user);
        const ids = Array.isArray(req.body.ids) ? req.body.ids : [];

        if (ids.length > 0) {
            await Notification.updateMany({
                ...filter,
                _id: { $in: ids }
            }, {
                $set: { isRead: true }
            });
        } else {
            await Notification.updateMany(filter, {
                $set: { isRead: true }
            });
        }

        const unreadCount = await Notification.countDocuments({ ...filter, isRead: false });
        res.status(200).json({ message: 'Notifications marked as read.', unreadCount });
    } catch (err) {
        res.status(500).json({ message: 'Could not update notifications.' });
    }
});

app.post('/api/user/messages', authenticate, authorizeRole('student'), [
    body('type').isIn(['progress', 'comment']).withMessage('Message type is invalid.'),
    body('text').trim().notEmpty().withMessage('Message text is required.').escape(),
    body('level').optional().trim().escape()
], async (req, res) => {
    const errors = validationResult(req);
    if (!errors.isEmpty()) {
        return res.status(400).json({ errors: errors.array() });
    }

    try {
        const sender = await User.findOne({ studentId: req.user.studentId }).lean();
        if (!sender) {
            return res.status(404).json({ message: 'User not found.' });
        }

        const record = new AdminMessage({
            senderStudentId: sender.studentId,
            senderName: sender.name,
            type: req.body.type,
            level: req.body.level || '',
            text: req.body.text
        });

        await record.save();

        await createNotification({
            recipientRole: 'admin',
            title: req.body.type === 'progress' ? 'New progress update' : 'New user comment',
            message: `${sender.name} sent a ${req.body.type === 'progress' ? 'progress update' : 'comment'} for admin review.`,
            type: req.body.type,
            relatedMessageId: record._id
        });

        await createNotification({
            recipientRole: 'student',
            recipientStudentId: sender.studentId,
            title: 'Message sent',
            message: 'Your message was sent to admin successfully.',
            type: 'confirmation',
            relatedMessageId: record._id
        });

        res.status(201).json({ message: 'Your message was sent to admin.', record });
    } catch (err) {
        res.status(500).json({ message: 'Message could not be sent.' });
    }
});

app.get('/api/user/messages', authenticate, authorizeRole('student'), async (req, res) => {
    try {
        const records = await AdminMessage.find({ senderStudentId: req.user.studentId }).sort({ createdAt: -1 }).lean();
        res.status(200).json(records);
    } catch (err) {
        res.status(500).json({ message: 'Messages could not be loaded.' });
    }
});

app.get('/api/admin/messages', authenticate, authorizeRole('admin'), async (req, res) => {
    try {
        const filter = {};
        if (req.query.type && ['progress', 'comment'].includes(req.query.type)) {
            filter.type = req.query.type;
        }

        const records = await AdminMessage.find(filter).sort({ createdAt: -1 }).lean();
        res.status(200).json(records);
    } catch (err) {
        res.status(500).json({ message: 'Admin messages could not be loaded.' });
    }
});

app.put('/api/admin/messages/:id/review', authenticate, authorizeRole('admin'), async (req, res) => {
    try {
        const record = await AdminMessage.findByIdAndUpdate(
            req.params.id,
            { status: 'reviewed', reviewedAt: new Date() },
            { new: true }
        );

        if (!record) {
            return res.status(404).json({ message: 'Message not found.' });
        }

        await createNotification({
            recipientRole: 'student',
            recipientStudentId: record.senderStudentId,
            title: 'Admin reviewed your message',
            message: 'Admin has reviewed your latest message.',
            type: 'review',
            relatedMessageId: record._id
        });

        res.status(200).json({ message: 'Message reviewed.', record });
    } catch (err) {
        res.status(500).json({ message: 'Message could not be reviewed.' });
    }
});

app.put('/api/admin/messages/:id/reply', authenticate, authorizeRole('admin'), [
    body('reply').trim().notEmpty().withMessage('Reply text is required.').escape()
], async (req, res) => {
    const errors = validationResult(req);
    if (!errors.isEmpty()) {
        return res.status(400).json({ errors: errors.array() });
    }

    try {
        const record = await AdminMessage.findByIdAndUpdate(
            req.params.id,
            {
                status: 'replied',
                adminReply: req.body.reply,
                repliedAt: new Date()
            },
            { new: true }
        );

        if (!record) {
            return res.status(404).json({ message: 'Message not found.' });
        }

        await createNotification({
            recipientRole: 'student',
            recipientStudentId: record.senderStudentId,
            title: 'Admin replied to your message',
            message: 'You received a new reply from admin.',
            type: 'reply',
            relatedMessageId: record._id
        });

        res.status(200).json({ message: 'Reply sent successfully.', record });
    } catch (err) {
        res.status(500).json({ message: 'Reply could not be sent.' });
    }
});

app.delete('/api/admin/messages/:id', authenticate, authorizeRole('admin'), async (req, res) => {
    try {
        const record = await AdminMessage.findByIdAndDelete(req.params.id);
        if (!record) {
            return res.status(404).json({ message: 'Message not found.' });
        }

        await Notification.deleteMany({ relatedMessageId: record._id });
        res.status(200).json({ message: 'Message deleted.' });
    } catch (err) {
        res.status(500).json({ message: 'Message could not be deleted.' });
    }
});

// Serve user dashboard
app.get('/dashboard', (req, res) => {
    res.sendFile(path.join(__dirname, 'userdashboard.html'));
});

app.get('/userdashboard', (req, res) => {
    res.sendFile(path.join(__dirname, 'userdashboard.html'));
});

app.get("/", (req, res) => res.send("Server is running"));
// 1. Barattoota hunda fiduuf (Agarsiisuu)
app.get('/api/admin/students', async (req, res) => {
    try {
        const students = await User.find().sort({ createdAt: -1 }); // Warra haaraa gubbaatti fida

        // Old records keessatti emergency/family data ContactEmergency keessa qofa yoo ta'e walitti maku
        const merged = await Promise.all(
            students.map(async (student) => {
                const plain = student.toObject();
                const safeRecord = {
                    ...plain,
                    status: plain.status || 'pending',
                    role: plain.role || 'student'
                };

                const hasEmergencyData = safeRecord.eName || safeRecord.ePhone || safeRecord.fName || safeRecord.fPhone;
                if (hasEmergencyData) return safeRecord;

                const contact = await ContactEmergency.findOne({ universityId: safeRecord.studentId }).lean();
                if (!contact) return safeRecord;

                return {
                    ...safeRecord,
                    eName: contact.eName || safeRecord.eName,
                    ePhone: contact.ePhone || safeRecord.ePhone,
                    eRel: contact.eRel || safeRecord.eRel,
                    fName: contact.fName || safeRecord.fName,
                    fPhone: contact.fPhone || safeRecord.fPhone,
                    fRel: contact.fRel || safeRecord.fRel
                };
            })
        );

        res.json(merged);
    } catch (err) {
        res.status(500).json({ message: "Failed to fetch data" });
    }
});

// 2. Barataa balleessuuf (Delete)
app.delete('/api/admin/delete/:id', authenticate, authorizeRole('admin'), async (req, res) => {
    try {
        const studentId = req.params.id;
        const deletedUser = await User.findOneAndDelete({ studentId: studentId });
        
        if (!deletedUser) {
            return res.status(404).json({ message: "Student not found" });
        }
        res.json({ message: "Student with ID " + studentId + " has been deleted!" });
    } catch (err) {
        res.status(500).json({ message: "An error occurred while processing" });
    }
});

app.put('/api/admin/approve', authenticate, authorizeRole('admin'), async (req, res) => {
    try {
        console.log('Approval request received:', req.body, req.query);
        
        const studentId = req.query.studentId || req.body.studentId; 
        console.log('Processing approval for studentId:', studentId);

        if (!studentId) {
            console.log('Error: No studentId provided');
            return res.status(400).json({ message: "Student ID not provided!" });
        }

        // Try multiple ways to find the user
        let user = null;
        
        // 1. Try by studentId
        user = await User.findOne({ studentId: studentId });
        console.log('User found by studentId:', user ? 'Yes' : 'No');
        
        // 2. Try by universityId if not found
        if (!user) {
            user = await User.findOne({ universityId: studentId });
            console.log('User found by universityId:', user ? 'Yes' : 'No');
        }
        
        // 3. Try by email if still not found
        if (!user) {
            user = await User.findOne({ email: studentId });
            console.log('User found by email:', user ? 'Yes' : 'No');
        }
        
        // 4. Try case-insensitive search for studentId
        if (!user) {
            user = await User.findOne({ 
                studentId: { $regex: new RegExp(`^${studentId}$`, 'i') }
            });
            console.log('User found by case-insensitive studentId:', user ? 'Yes' : 'No');
        }
        
        // 5. Try case-insensitive search for universityId
        if (!user) {
            user = await User.findOne({ 
                universityId: { $regex: new RegExp(`^${studentId}$`, 'i') }
            });
            console.log('User found by case-insensitive universityId:', user ? 'Yes' : 'No');
        }
        
        if (!user) {
            // For debugging, show all users
            const allUsers = await User.find({});
            console.log('All users in database:', allUsers.map(u => ({ 
                studentId: u.studentId, 
                universityId: u.universityId,
                email: u.email,
                name: u.name, 
                status: u.status 
            })));
            console.log('Error: User not found for ID:', studentId);
            console.log('Available IDs:', allUsers.map(u => ({ 
                studentId: u.studentId, 
                universityId: u.universityId,
                email: u.email
            })));
            return res.status(404).json({ message: "Student not found" });
        }
        
        console.log('Found user:', { studentId: user.studentId, universityId: user.universityId, name: user.name, status: user.status });

        // Generate a temporary password if user doesn't have one
        let passwordToSend = user.password;
        console.log('Current user password exists:', !!user.password);
        
        if (!user.password || user.password === '') {
            const tempPassword = Math.random().toString(36).slice(-8) + 'A1!';
            console.log('Generated temporary password:', tempPassword);
            const hashedPassword = await bcrypt.hash(tempPassword, 10);
            passwordToSend = tempPassword;
            
            user.password = hashedPassword;
        } else {
            console.log('Using existing password (hashed)');
        }

        // Update user status to active
        console.log('Updating user status to active');
        user.status = 'active';
        await user.save();
        console.log('User saved successfully');

        // Create notification with login credentials
        console.log(`Creating notification for student: ${studentId}, password: ${passwordToSend}`);
        console.log('Notification data:', {
            recipientRole: 'student',
            recipientStudentId: studentId,
            title: 'Registration Approved - Login Credentials',
            message: `Your registration has been approved! Your Student ID: ${studentId}, Password: ${passwordToSend}`,
            type: 'approval',
            includeCredentials: true,
            credentials: {
                studentId: studentId,
                password: passwordToSend
            }
        });
        
        try {
            const notification = await createNotification({
                recipientRole: 'student',
                recipientStudentId: studentId,
                title: 'Registration Approved - Login Credentials',
                message: `Your registration has been approved! Your Student ID: ${studentId}, Password: ${passwordToSend}`,
                type: 'approval',
                includeCredentials: true,
                credentials: {
                    studentId: studentId,
                    password: passwordToSend
                }
            });
            console.log('Notification created successfully:', notification._id);
            console.log('Full notification object:', notification);
            
            // Verify notification was saved correctly
            const savedNotification = await Notification.findById(notification._id);
            console.log('Verified saved notification:', savedNotification);
            
        } catch (notificationError) {
            console.error('Failed to create notification:', notificationError);
            throw notificationError;
        }

        const response = { 
            message: "Barataan mirkanaa'eera! Password sent to user.", 
            user: {
                studentId: user.studentId,
                name: user.name,
                email: user.email,
                status: user.status,
                role: user.role
            },
            passwordSent: true,
            notificationId: notification._id
        };
        
        console.log('Sending response:', response);
        res.json(response);
        
    } catch (err) {
        console.error('Approval error details:', err);
        console.error('Error stack:', err.stack);
        res.status(500).json({ message: "Error: " + err.message });
    }
});

app.put('/api/admin/make-admin', authenticate, authorizeRole('admin'), async (req, res) => {
    try {
        const studentId = req.query.studentId || req.body.studentId;

        if (!studentId) {
            return res.status(400).json({ message: "Student ID not provided!" });
        }

        const updatedUser = await User.findOneAndUpdate(
            { studentId: studentId },
            { role: 'admin' },
            { new: true }
        );

        if (!updatedUser) {
            return res.status(404).json({ message: "Student not found" });
        }
        res.json({ message: "Student has been made admin!", user: updatedUser });
    } catch (err) {
        res.status(500).json({ message: "Error: " + err.message });
    }
});

app.post('/api/admin/add-student', authenticate, authorizeRole('admin'), [
    body('studentId').trim().notEmpty().withMessage('Student ID is required.').escape(),
    body('name').trim().notEmpty().withMessage('Name is required.').escape(),
    body('email').trim().isEmail().withMessage('Valid email is required.').normalizeEmail(),
    body('role').optional().isIn(['student', 'admin']).withMessage('Role must be student or admin.')
], async (req, res) => {
    const errors = validationResult(req);
    if (!errors.isEmpty()) {
        return res.status(400).json({ errors: errors.array() });
    }

    try {
        const { studentId, name, email, status, role } = req.body;
        const existing = await User.findOne({ studentId });
        if (existing) {
            return res.status(400).json({ message: "Student ID already exists." });
        }

        const generatedPassword = crypto.randomBytes(6).toString('hex');
        const hashedPw = await bcrypt.hash(generatedPassword, 10);

        const newUser = new User({
            studentId,
            name,
            email,
            password: hashedPw,
            status: status || 'pending',
            role: role || 'student'
        });
        await newUser.save();

        if (email) {
            try {
                await sendPasswordEmail(email, generatedPassword);
            } catch (emailErr) {
                console.error('Unable to send password email:', emailErr);
                return res.status(201).json({ message: 'Student created, but email send failed.' });
            }
        }

        res.status(200).json({ message: "Barataan galmaa'eera fi password email irratti ergameera." });
    } catch (err) {
        res.status(500).json({ error: err.message });
    }
});

app.put('/api/admin/update-student', authenticate, authorizeRole('admin'), [
    body('studentId').trim().notEmpty().withMessage('Student ID is required.').escape(),
    body('name').optional().trim().notEmpty().withMessage('Name cannot be empty.').escape(),
    body('email').optional().trim().isEmail().withMessage('Valid email is required.').normalizeEmail(),
    body('status').optional().isIn(['pending', 'active', 'blocked']).withMessage('Invalid status value.'),
    body('role').optional().isIn(['student', 'admin']).withMessage('Role must be student or admin.')
], async (req, res) => {
    const errors = validationResult(req);
    if (!errors.isEmpty()) {
        return res.status(400).json({ errors: errors.array() });
    }

    try {
        const { studentId, name, email, status, role } = req.body;
        const updates = {};

        if (typeof name === 'string') updates.name = name;
        if (typeof email === 'string') updates.email = email;
        if (typeof status === 'string') updates.status = status;
        if (typeof role === 'string') updates.role = role;

        if (!Object.keys(updates).length) {
            return res.status(400).json({ message: 'No user fields provided to update.' });
        }

        const updatedUser = await User.findOneAndUpdate(
            { studentId },
            updates,
            { new: true }
        );

        if (!updatedUser) {
            return res.status(404).json({ message: 'Student not found.' });
        }

        res.status(200).json({
            message: 'User information updated successfully.',
            user: {
                studentId: updatedUser.studentId,
                name: updatedUser.name,
                email: updatedUser.email,
                status: updatedUser.status,
                role: updatedUser.role
            }
        });
    } catch (err) {
        res.status(500).json({ message: 'Could not update user information.' });
    }
});

app.put('/api/admin/reset-student-password', authenticate, authorizeRole('admin'), [
    body('studentId').trim().notEmpty().withMessage('Student ID is required.').escape(),
    body('newPassword')
        .trim()
        .isLength({ min: 6 })
        .withMessage('New password must be at least 6 characters.')
], async (req, res) => {
    const errors = validationResult(req);
    if (!errors.isEmpty()) {
        return res.status(400).json({ errors: errors.array() });
    }

    try {
        const { studentId, newPassword } = req.body;
        const hashedPw = await bcrypt.hash(newPassword, 10);

        const updatedUser = await User.findOneAndUpdate(
            { studentId },
            { password: hashedPw },
            { new: true }
        );

        if (!updatedUser) {
            return res.status(404).json({ message: 'Student not found.' });
        }

        res.status(200).json({ message: 'User password reset successfully.' });
    } catch (err) {
        res.status(500).json({ message: 'Could not reset password.' });
    }
});

app.post('/api/admin/upload-resource', authenticate, authorizeRole('admin'), csrfProtection, upload.single('resource'), (req, res) => {
    try {
        if (!req.file) {
            return res.status(400).json({ message: 'No file uploaded.' });
        }

        res.status(200).json({ message: 'File uploaded securely.', filename: req.file.filename });
    } catch (err) {
        console.error('Upload error:', err);
        res.status(500).json({ message: 'File upload failed.' });
    }
});
app.get('/api/students', (req, res) => {
  res.json([
    { name: "Test User", email: "test@gmail.com" }
  ]);
});

// Test endpoint for notification system
app.get('/api/test-notification', async (req, res) => {
    try {
        console.log('Testing notification system...');
        
        // Check if there are any users
        const users = await User.find({});
        console.log('Users in database:', users.length);
        
        if (users.length === 0) {
            return res.json({ message: 'No users found in database' });
        }
        
        const testUser = users[0];
        console.log('Testing with user:', testUser.studentId);
        
        // Create a test notification
        const notification = await createNotification({
            recipientRole: 'student',
            recipientStudentId: testUser.studentId,
            title: 'Test Notification',
            message: 'This is a test notification',
            type: 'test',
            includeCredentials: true,
            credentials: {
                studentId: testUser.studentId,
                password: 'test123'
            }
        });
        
        console.log('Test notification created:', notification._id);
        
        // Check if notification can be retrieved
        const retrievedNotification = await Notification.findById(notification._id);
        console.log('Retrieved notification:', retrievedNotification);
        
        res.json({
            message: 'Notification system test completed',
            testUserId: testUser.studentId,
            notificationId: notification._id,
            notificationData: retrievedNotification
        });
        
    } catch (err) {
        console.error('Test notification error:', err);
        res.status(500).json({ message: 'Test failed: ' + err.message });
    }
});

const PORT = process.env.PORT || 5000;
const WORKER_COUNT = parseInt(process.env.WORKER_COUNT, 10) || os.cpus().length;
const MONGO_URI = process.env.MONGO_URI || 'mongodb://127.0.0.1:27017/auwcmsj';

async function startServer() {
    // MongoDB connection is handled in primary process
    // Workers just need to start the server
    app.listen(PORT, () => console.log(`🚀 Worker ${process.pid} listening on port ${PORT}`));
}

// Simplified startup without clustering for now
(async () => {
    try {
        console.log('🔄 Connecting to MongoDB...');
        await mongoose.connect(MONGO_URI, {
            serverSelectionTimeoutMS: 30000,
            connectTimeoutMS: 30000
        });
        console.log('✅ MongoDB Connected: auwcmsj');
        
        // Test the connection
        mongoose.connection.once('open', () => {
            console.log('🔗 MongoDB connection opened successfully');
        });
        
        mongoose.connection.on('error', (err) => {
            console.error('❌ MongoDB connection error:', err);
        });
        
        await createDefaultAccounts();
        
        app.listen(PORT, () => console.log(`🚀 Server listening on port ${PORT}`));
    } catch (err) {
        console.error('❌ MongoDB connection failed:', err.message);
        console.error('❌ Full error:', err);
        process.exit(1);
    }
})();
 
