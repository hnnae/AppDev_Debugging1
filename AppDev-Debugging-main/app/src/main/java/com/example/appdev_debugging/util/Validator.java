
package com.example.appdev_debugging.util;

import java.util.regex.Pattern;

public class Validator {

    public static final int MIN_PASSWORD_LENGTH = 8;

    private static final Pattern EMAIL_PATTERN =
            Pattern.compile(
                    "^[a-z0-9._%+-]+@[a-z0-9.-]+\\.[a-z]{2,}$"
            );

    private Validator() {}

    public static String validateFullName(String name) {
        if (name == null || name.trim().isEmpty()) {
            return "Full name is required";
        }

        if (name.trim().length() < 2) {
            return "Full name is too short";
        }

        return null;
    }

    public static String validateEmail(String email) {
        if (email == null || email.trim().isEmpty()) {
            return "Email is required";
        }

        // Reject uppercase letters before any normalization.
        if (!email.equals(email.toLowerCase(java.util.Locale.ROOT))) {
            return "Email must contain lowercase letters only";
        }

        if (!EMAIL_PATTERN.matcher(email.trim()).matches()) {
            return "Enter a valid email address";
        }

        return null;
    }

    public static String validateNewPassword(String password) {
        if (password == null || password.isEmpty()) {
            return "Password is required";
        }

        if (password.length() < MIN_PASSWORD_LENGTH) {
            return "Password must be at least 8 characters";
        }

        boolean uppercase = false;
        boolean lowercase = false;
        boolean digit = false;
        boolean special = false;

        for (char c : password.toCharArray()) {
            if (Character.isUpperCase(c)) {
                uppercase = true;
            } else if (Character.isLowerCase(c)) {
                lowercase = true;
            } else if (Character.isDigit(c)) {
                digit = true;
            } else {
                special = true;
            }
        }

        if (!uppercase) return "Password needs an uppercase letter";
        if (!lowercase) return "Password needs a lowercase letter";
        if (!digit) return "Password needs a number";
        if (!special) return "Password needs a special character";

        return null;
    }

    public static String validateLoginPassword(String password) {
        if (password == null || password.isEmpty()) {
            return "Password is required";
        }

        return null;
    }

    public static String validatePasswordConfirmation(
            String password, String confirm) {

        if (confirm == null || confirm.isEmpty()) {
            return "Please confirm your password";
        }

        if (!confirm.equals(password)) {
            return "Passwords do not match";
        }

        return null;
    }
}
