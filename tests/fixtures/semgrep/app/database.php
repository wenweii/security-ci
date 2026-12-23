<?php

use Illuminate\Http\Request;
use Illuminate\Support\Facades\DB;

function lookup(Request $request): void
{
    $label = $request->input('label');
    $query = DB::table('preferences');

    // ruleid: laravel-review-request-in-raw-sql
    DB::select('select id from preferences where label = ' . $label);
    // ruleid: laravel-review-request-in-raw-sql
    $query->whereRaw('label = ' . request()->input('label'));
    // ruleid: laravel-review-request-in-raw-sql
    $query->select(\Illuminate\Support\Facades\DB::raw('label = ' . $_POST['label']));

    // ok: laravel-review-request-in-raw-sql
    DB::select('select id from preferences where label = ?', [$label]);
    // ok: laravel-review-request-in-raw-sql
    $query->whereRaw('label = ?', [request()->input('label')]);
    // ok: laravel-review-request-in-raw-sql
    $query->where('label', $label);
    // ok: laravel-review-request-in-raw-sql
    $query->orderByRaw('created_at DESC');
}
