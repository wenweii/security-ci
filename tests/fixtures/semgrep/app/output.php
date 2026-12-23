<?php

use Illuminate\Http\Request;

final class PreferencesPresenter
{
    public function renderLabels(Request $request): void
    {
        $label = $_GET['label'];
        // ruleid: php-review-request-output
        echo $label;
        // ruleid: php-review-request-output
        print request()->query('label');
        // ruleid: php-review-request-output
        echo $request->input('label');

        // ok: php-review-request-output
        echo htmlspecialchars($label, ENT_QUOTES | ENT_SUBSTITUTE, 'UTF-8');
        // ok: php-review-request-output
        echo e(request('label'));
        // ok: php-review-request-output
        echo 'Preferences';
    }
}

// ok: laravel-review-blade-unescaped-output
// Documentation can include literal Blade syntax, such as {!! $label !!}.
