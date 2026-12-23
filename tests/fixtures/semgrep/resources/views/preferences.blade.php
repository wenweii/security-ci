{{-- ruleid: laravel-review-blade-unescaped-output --}}
<p>{!! $label !!}</p>
{{-- ruleid: laravel-review-blade-unescaped-output --}}
<p>{!!
    $label
!!}</p>

{{-- ok: laravel-review-blade-unescaped-output --}}
<p>{{ $label }}</p>
{{-- ok: laravel-review-blade-unescaped-output --}}
{{-- {!! $example !!} --}}
{{-- ok: laravel-review-blade-unescaped-output --}}
<p>@{!! $example !!}</p>
@verbatim
{{-- ok: laravel-review-blade-unescaped-output --}}
<p>{!! $example !!}</p>
@endverbatim
