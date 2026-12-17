
const express = require('express');
const mongoose = require('mongoose');
const passport = require('passport');
const LocalStrategy = require('passport-local').Strategy;
const session = require('express-session');
const bcrypt = require('bcrypt');
const User = require('./models/User');

const app = express();

app.use(express.urlencoded({ extended: false }));
app.use(express.json());

mongoose.connect('mongodb://127.0.0.1:27017/PassportDB')
    .then(() => console.log('MongoDB Connected'))
    .catch(err => console.log(err));

app.use(session({
    secret: 'collegeSecret123',
    resave: false,
    saveUninitialized: false
}));

app.use(passport.initialize());
app.use(passport.session());

passport.use(new LocalStrategy(
    async (username, password, done) => {
        try {
            const user = await User.findOne({ username });

            if (!user) {
                return done(null, false);
            }

            const valid = await bcrypt.compare(password, user.password);

            if (!valid) {
                return done(null, false);
            }

            return done(null, user);
        } catch (err) {
            return done(err);
        }
    }
));

passport.serializeUser((user, done) => {
    done(null, user.id);
});

passport.deserializeUser(async (id, done) => {
    try {
        const user = await User.findById(id);
        done(null, user || false);
    } catch (err) {
        done(err);
    }
});

app.post('/register', async (req, res) => {
    try {
        const { username, password } = req.body;

        const existingUser = await User.findOne({ username });

        if (existingUser) {
            return res.status(409).json({
                message: 'Username already exists'
            });
        }

        const hashedPassword = await bcrypt.hash(password, 10);

        const newUser = new User({
            username,
            password: hashedPassword
        });

        await newUser.save();

        res.status(201).json({
            message: 'User registered successfully'
        });

    } catch (err) {
        res.status(500).json({
            message: 'Registration failed'
        });
    }
});

app.post('/login', passport.authenticate('local'), (req, res) => {
    res.json({
        message: 'Login successful',
        username: req.user.username
    });
});

app.get('/home', (req, res) => {
    if (req.isAuthenticated()) {
        return res.json({
            message: 'Welcome to Home Page',
            username: req.user.username
        });
    }

    res.status(401).json({
        message: 'Unauthorized. Please login first.'
    });
});

app.post('/logout', (req, res, next) => {
    req.logout(err => {
        if (err) {
            return next(err);
        }

        res.json({
            message: 'Logout successful'
        });
    });
});

app.listen(3001, () => {
    console.log('Server running on port 3001');
});

module.exports = app;
