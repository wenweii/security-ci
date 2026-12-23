<?php

use Illuminate\Foundation\Configuration\Middleware;

return function (Middleware $middleware): void {
    // ruleid: laravel-review-csrf-catch-all-exclusion
    $middleware->validateCsrfTokens(except: ['callbacks/billing', '*']);
    // ruleid: laravel-review-csrf-catch-all-exclusion
    $middleware->preventRequestForgery(originOnly: false, except: ['/*']);
    // ruleid: laravel-review-csrf-catch-all-exclusion
    $middleware->validateCsrfTokens(['*']);

    // ok: laravel-review-csrf-catch-all-exclusion
    $middleware->validateCsrfTokens(except: ['callbacks/billing']);
    // ok: laravel-review-csrf-catch-all-exclusion
    $middleware->preventRequestForgery(except: []);
    // ok: laravel-review-csrf-catch-all-exclusion
    $middleware->unrelatedSetting(['*']);
};
