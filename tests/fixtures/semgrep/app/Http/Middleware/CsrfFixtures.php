<?php

namespace App\Http\Middleware;

use Illuminate\Foundation\Http\Middleware\VerifyCsrfToken as FrameworkCsrfMiddleware;

class CsrfWithCatchAll extends FrameworkCsrfMiddleware
{
    // ruleid: laravel-review-csrf-catch-all-exclusion
    protected $except = ['*'];
}

class CsrfWithNarrowException extends FrameworkCsrfMiddleware
{
    // ok: laravel-review-csrf-catch-all-exclusion
    protected $except = ['callbacks/billing'];
}

class UnrelatedMiddleware extends CustomMiddleware
{
    // ok: laravel-review-csrf-catch-all-exclusion
    protected $except = ['*'];
}
