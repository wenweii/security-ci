<?php

use Illuminate\Foundation\Http\Middleware\ValidateCsrfToken as CsrfMiddleware;
use Illuminate\Support\Facades\Route;

// ruleid: laravel-review-route-csrf-middleware-removal
Route::post('/preferences', $update)->withoutMiddleware(CsrfMiddleware::class);
// ruleid: laravel-review-route-csrf-middleware-removal
Route::post('/preferences/theme', $updateTheme)->withoutMiddleware([\Illuminate\Foundation\Http\Middleware\PreventRequestForgery::class]);
// ruleid: laravel-review-route-csrf-middleware-removal
Route::post('/preferences/layout', $updateLayout)->withoutMiddleware([\App\Http\Middleware\VerifyCsrfToken::class]);

// ok: laravel-review-route-csrf-middleware-removal
Route::post('/preferences', $update);
// ok: laravel-review-route-csrf-middleware-removal
Route::post('/preferences', $update)->withoutMiddleware([ThrottleRequests::class]);
