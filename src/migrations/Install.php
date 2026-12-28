<?php

namespace facilo\portero\migrations;

use CraftCms\Cms\Database\Migration;
use CraftCms\Cms\Database\Table;
use Illuminate\Database\Schema\Blueprint;
use Illuminate\Support\Facades\Schema;

class Install extends Migration
{
    public function up(): void
    {
        Schema::create('portero_identities', function (Blueprint $table) {
            $table->integer('id', true);
            $table->char('connectionUid', 36);
            $table->string('subject', 512);
            $table->char('subjectHash', 64);
            $table->integer('userId');
            $table->dateTime('dateCreated');
            $table->dateTime('lastSignIn')->nullable();
            $table->unique(['connectionUid', 'subjectHash']);
            $table->foreign('userId')->references('id')->on(Table::USERS)->cascadeOnDelete();
        });

        Schema::create('portero_attempts', function (Blueprint $table) {
            $table->integer('id', true);
            $table->char('connectionUid', 36);
            $table->string('protocol', 8);
            $table->string('stage', 16);
            $table->string('outcome', 16);
            $table->string('reasonCode', 32)->nullable();
            $table->string('maskedEmail', 255)->nullable();
            $table->integer('userId')->nullable();
            $table->dateTime('dateCreated')->index();
        });

        Schema::create('portero_flows', function (Blueprint $table) {
            $table->integer('id', true);
            $table->char('connectionUid', 36);
            $table->string('kind', 8);
            $table->string('returnPath', 1024)->nullable();
            $table->string('requestId', 64)->unique();
            $table->string('nonce', 64)->nullable();
            $table->string('codeVerifier', 96)->nullable();
            $table->char('bindingHash', 64);
            $table->integer('expiresAt');
            $table->integer('usedAt')->nullable();
        });

        Schema::create('portero_replay', function (Blueprint $table) {
            $table->integer('id', true);
            $table->char('assertionHash', 64)->unique();
            $table->integer('expiresAt');
        });

        Schema::create('portero_sessions', function (Blueprint $table) {
            $table->integer('id', true);
            $table->char('connectionUid', 36);
            $table->char('nameHash', 64);
            $table->char('refHash', 64)->nullable();
            $table->string('craftToken', 100)->index();
            $table->integer('userId');
            $table->dateTime('dateCreated');
            $table->dateTime('dateEnded')->nullable();
            $table->index(['connectionUid', 'nameHash']);
            $table->foreign('userId')->references('id')->on(Table::USERS)->cascadeOnDelete();
        });

        Schema::create('portero_state', function (Blueprint $table) {
            $table->char('connectionUid', 36)->primary();
            $table->integer('lastTestPassed')->nullable();
            $table->text('metadata')->nullable();
            $table->integer('metadataFetched')->nullable();
            $table->integer('metadataFailed')->nullable();
            $table->integer('certificatesChanged')->nullable();
        });
    }

    public function down(): void
    {
        foreach (['state', 'sessions', 'replay', 'flows', 'attempts', 'identities'] as $table) {
            Schema::dropIfExists("portero_$table");
        }
    }
}
